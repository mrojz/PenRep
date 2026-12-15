package com.penrep;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.RedirectionMode;
import burp.api.montoya.http.RequestOptions;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;

import javax.swing.*;
import javax.swing.table.AbstractTableModel;
import java.awt.*;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.Set;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.function.Supplier;

/** Login flows in Burp: recording them ("Save as PenRep login flow") and getting a fresh session for a role before a retest. */
final class LoginFlows {
    static final int MAX_STEPS = 15;
    private static final long CACHE_MS = 10 * 60 * 1000;

    private final MontoyaApi api;
    private final ExecutorService pool;
    private static final long ANALYSIS_TIMEOUT_MS = 3 * 60 * 1000;
    private static final Color GREEN = new Color(0x1E8449);
    private static final Color AMBER = new Color(0xB9770E);
    private static final Color RED = new Color(0xC0392B);

    private final Supplier<PenRepClient> client;
    private final Supplier<String> aiModel;
    private final Map<String, Object[]> cache = new ConcurrentHashMap<>();

    LoginFlows(MontoyaApi api, ExecutorService pool, Supplier<PenRepClient> client, Supplier<String> model) {
        this.api = api;
        this.pool = pool;
        this.client = client;
        this.aiModel = model;
    }

    static final class Acquired {
        SessionManager.Session session;
        /** Where the session came from, for the dialog: "login flow 'User A'", "Proxy history", ... */
        String source = "";
        final List<String> warnings = new ArrayList<>();
    }

    // ---------- sending ----------
    static HttpService service(String url) {
        URI uri = URI.create(url);
        boolean secure = "https".equalsIgnoreCase(uri.getScheme());
        int port = uri.getPort() > 0 ? uri.getPort() : secure ? 443 : 80;
        return HttpService.httpService(uri.getHost(), port, secure);
    }

    HttpRequestResponse send(String url, byte[] raw) {
        HttpRequest req = HttpRequest.httpRequest(service(url), ByteArray.byteArray(raw));
        return api.http().sendRequest(req, RequestOptions.requestOptions().withRedirectionMode(RedirectionMode.NEVER));
    }

    private final SessionManager.Sender sender = (url, raw) -> {
        HttpRequestResponse rr = send(url, raw);
        return rr.response() == null ? null : rr.response().toByteArray().getBytes();
    };

    private static SessionManager.OtpPrompt otpPrompt(Component parent, String role) {
        return (step, url) -> {
            String[] out = {null};
            try {
                SwingUtilities.invokeAndWait(() -> out[0] = JOptionPane.showInputDialog(parent,
                        "Login flow \"" + role + "\", step " + step + " needs a new one-time code\n" + url + "\n\nEnter the code:",
                        "PenRep - one-time code", JOptionPane.QUESTION_MESSAGE));
            } catch (Exception e) {
                return null;
            }
            return out[0];
        };
    }

    /** Saved value rules; null (flows saved before rules existed) means they are detected from the recording at replay. */
    static List<Correlation.Rule> rules(Object raw) {
        if (raw == null) return null;
        List<Correlation.Rule> out = new ArrayList<>();
        for (Object o : Json.list(raw)) out.add(Correlation.Rule.fromJson(Json.obj(o)));
        return out;
    }

    static List<SessionManager.Step> steps(List<Object> raw) {
        Base64.Decoder d = Base64.getDecoder();
        List<SessionManager.Step> out = new ArrayList<>();
        for (Object o : raw) {
            Map<String, Object> m = Json.obj(o);
            SessionManager.Step s = new SessionManager.Step();
            s.url = Json.str(m.get("url"));
            s.request = d.decode(Json.str(m.get("request_b64")));
            String resp = Json.str(m.get("response_b64"));
            s.response = resp.isEmpty() ? null : d.decode(resp);
            s.otp = Json.str(m.get("otp"));
            out.add(s);
        }
        return out;
    }

    /** Role names with a login flow in the project. */
    List<String> roles(String projectId) throws PenRepClient.PenRepException {
        List<String> out = new ArrayList<>();
        for (Object o : Json.list(client.get().loginFlows(projectId).get("flows"))) out.add(Json.str(Json.obj(o).get("role")));
        return out;
    }

    void forget(String projectId, String role) {
        cache.remove(projectId + "|" + role);
    }

    /**
     * A fresh session for the role: its login flow replayed (cached for 10 minutes), else the newest authenticated request
     * to the host in Proxy history, else null (send as recorded).
     */
    Acquired acquire(String projectId, String role, String url, boolean fresh, Component parent, SessionManager.Log log) {
        Acquired a = new Acquired();
        String key = projectId + "|" + role;
        Object[] hit = cache.get(key);
        if (!fresh && hit != null && System.currentTimeMillis() - (Long) hit[1] < CACHE_MS) {
            a.session = (SessionManager.Session) hit[0];
            a.source = a.session.source + " (reused, logged in " + ((System.currentTimeMillis() - (Long) hit[1]) / 60000) + " min ago)";
            return a;
        }
        try {
            List<Object> flows = Json.list(client.get().loginFlows(projectId).get("flows"));
            Map<String, Object> flow = null;
            for (Object o : flows) {
                if (Json.str(Json.obj(o).get("role")).equalsIgnoreCase(role)) flow = Json.obj(o);
            }
            if (flow == null && role.isEmpty() && flows.size() == 1) flow = Json.obj(flows.get(0));
            Map<String, Object> analysis = flow == null ? Map.of() : Json.obj(flow.get("analysis"));
            if (flow != null && "not_replayable".equals(Json.str(analysis.get("verdict"))) && !Boolean.TRUE.equals(analysis.get("verified"))) {
                a.warnings.add("The login flow \"" + Json.str(flow.get("role")) + "\" can't be replayed automatically ("
                        + Json.str(analysis.get("reason")) + "); log in in the browser instead");
                flow = null;
            }
            if (flow != null) {
                String name = Json.str(flow.get("role"));
                log.line("Logging in as \"" + name + "\" with the saved login flow");
                Map<String, Object> full = client.get().loginFlow(Json.str(flow.get("id")));
                SessionManager.Session s = SessionManager.replay(steps(Json.list(full.get("steps"))), rules(full.get("rules")),
                        sender, otpPrompt(parent, name), log);
                s.source = "login flow \"" + name + "\"";
                if (s.isEmpty()) a.warnings.add("The login flow \"" + name + "\" returned no cookies or tokens");
                cache.put(key, new Object[]{s, System.currentTimeMillis()});
                a.session = s;
                a.source = s.source;
                return a;
            }
            if (!role.isEmpty() && a.warnings.isEmpty()) a.warnings.add("No login flow for role \"" + role + "\" in this project");
        } catch (SessionManager.FlowException e) {
            a.warnings.add("Login failed: " + e.getMessage());
        } catch (PenRepClient.PenRepException e) {
            a.warnings.add("Could not load the login flow: " + e.getMessage());
        }
        SessionManager.Session proxy = fromProxy(url);
        if (proxy != null) {
            a.session = proxy;
            a.source = proxy.source;
            if (!role.isEmpty()) a.warnings.add("Using the newest session from Proxy history, which may belong to another role than \"" + role + "\"");
        }
        return a;
    }

    /** The newest request to the host in Proxy history that carried a session and was not rejected. */
    SessionManager.Session fromProxy(String url) {
        String host = URI.create(url).getHost();
        List<ProxyHttpRequestResponse> history = api.proxy().history();
        for (int i = history.size() - 1; i >= 0 && i >= history.size() - 5000; i--) {
            ProxyHttpRequestResponse p = history.get(i);
            HttpRequest r = p.finalRequest();
            if (r == null || p.response() == null || r.httpService() == null || !host.equalsIgnoreCase(r.httpService().host())) continue;
            int code = p.response().statusCode();
            if (code >= 400 || code == 302 && p.response().headerValue("Location") != null
                    && p.response().headerValue("Location").toLowerCase().matches(".*(login|signin|sign-in|logon|auth).*")) continue;
            String raw = SessionManager.str(r.toByteArray().getBytes());
            if (!SessionManager.carriesSession(raw)) continue;
            SessionManager.Session s = SessionManager.fromRequest(raw);
            s.source = "Proxy history (" + r.method() + " " + r.pathWithoutQuery() + ")";
            return s;
        }
        return null;
    }

    /** Signs of a rejected session: 401, or a redirect to a login page. */
    static boolean looksLoggedOut(HttpRequestResponse rr) {
        if (rr == null || rr.response() == null) return false;
        int code = rr.response().statusCode();
        String loc = rr.response().headerValue("Location");
        return code == 401 || code >= 300 && code < 400 && loc != null && loc.toLowerCase().matches(".*(login|signin|sign-in|logon|session|expired).*");
    }

    // ---------- recording ----------
    private static final class StepRow {
        String url;
        String method;
        int status;
        byte[] request;
        byte[] response;
        String otp = "";
        String purpose = "";
    }

    private static final class StepsModel extends AbstractTableModel {
        private static final long serialVersionUID = 1L;
        private static final String[] COLUMNS = {"#", "Method", "URL", "Status", "What it does (AI)", "One-time code used (if any)"};
        final List<StepRow> rows = new ArrayList<>();

        @Override
        public int getRowCount() {
            return rows.size();
        }

        @Override
        public int getColumnCount() {
            return COLUMNS.length;
        }

        @Override
        public String getColumnName(int c) {
            return COLUMNS[c];
        }

        @Override
        public boolean isCellEditable(int r, int c) {
            return c == 5;
        }

        @Override
        public Object getValueAt(int r, int c) {
            StepRow s = rows.get(r);
            switch (c) {
                case 0: return r + 1;
                case 1: return s.method;
                case 2: return s.url;
                case 3: return s.status > 0 ? String.valueOf(s.status) : "-";
                case 4: return s.purpose;
                default: return s.otp;
            }
        }

        @Override
        public void setValueAt(Object v, int r, int c) {
            if (c == 5) rows.get(r).otp = v == null ? "" : v.toString().trim();
        }
    }

    private static final class RuleRow {
        Correlation.Rule rule;
        StepRow from;
    }

    private static final class RulesModel extends AbstractTableModel {
        private static final long serialVersionUID = 1L;
        private static final String[] COLUMNS = {"Use", "Value", "From step", "Found in", "Sent in", "Recorded value"};
        final List<RuleRow> rows = new ArrayList<>();
        transient List<StepRow> steps = List.of();

        @Override
        public int getRowCount() {
            return rows.size();
        }

        @Override
        public int getColumnCount() {
            return COLUMNS.length;
        }

        @Override
        public String getColumnName(int c) {
            return COLUMNS[c];
        }

        @Override
        public Class<?> getColumnClass(int c) {
            return c == 0 ? Boolean.class : String.class;
        }

        @Override
        public boolean isCellEditable(int r, int c) {
            return c == 0;
        }

        @Override
        public Object getValueAt(int r, int c) {
            RuleRow row = rows.get(r);
            Correlation.Rule rule = row.rule;
            switch (c) {
                case 0: return rule.enabled;
                case 1: return rule.name + (rule.ai ? " (AI)" : "");
                case 2: return steps.indexOf(row.from) + 1;
                case 3: return rule.where;
                case 4:
                    if (!rule.sendAs.isEmpty()) return "Session token, sent as " + rule.sendAs + (rule.usedIn.isEmpty() ? "" : "; " + rule.usedIn);
                    return rule.usedIn.isEmpty() ? "(session value only)" : rule.usedIn;
                default: return Correlation.mask(rule.recorded);
            }
        }

        @Override
        public void setValueAt(Object v, int r, int c) {
            if (c == 0) rows.get(r).rule.enabled = Boolean.TRUE.equals(v);
        }
    }

    /** The AI analysis shown in the record dialog, and the steps + rules that passed "Test login". */
    private static final class Analysis {
        Map<String, Object> result;
        int run;
        Boolean tested;
        String verified;
    }

    /** What was tested: the steps, their codes and the enabled rules (any change means the test must be run again). */
    private static String fingerprint(List<StepRow> rows, List<RuleRow> rules) {
        StringBuilder b = new StringBuilder();
        for (StepRow s : rows) b.append(s.url).append('|').append(Arrays.hashCode(s.request)).append('|').append(s.otp).append('\n');
        for (RuleRow r : rules) {
            b.append(rows.indexOf(r.from)).append('|').append(r.rule.name).append('|').append(r.rule.regex).append('|')
                    .append(r.rule.enabled).append('|').append(r.rule.sendAs).append('\n');
        }
        return b.toString();
    }

    /** Steps after the rule's own that send its recorded value anywhere (as is or URL-encoded), as the replay substitutes it. */
    static void aiUses(Correlation.Rule r, List<SessionManager.Step> steps) {
        List<String> used = new ArrayList<>();
        String enc = URLEncoder.encode(r.recorded, StandardCharsets.UTF_8);
        for (int j = r.from; j < steps.size(); j++) {
            String req = SessionManager.str(steps.get(j).request);
            if (req.contains(r.recorded) || req.contains(enc)) used.add("step " + (j + 1));
        }
        r.usedIn = String.join(", ", used);
    }

    private static int num(Object o) {
        return o instanceof Number ? ((Number) o).intValue() : 0;
    }

    private static String html(String s) {
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;");
    }

    private static List<Map<String, Object>> stepsJson(List<SessionManager.Step> steps) {
        Base64.Encoder b64 = Base64.getEncoder();
        List<Map<String, Object>> body = new ArrayList<>();
        for (SessionManager.Step s : steps) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("url", s.url);
            m.put("request_b64", b64.encodeToString(s.request));
            if (s.response != null) m.put("response_b64", b64.encodeToString(s.response));
            m.put("otp", s.otp);
            body.add(m);
        }
        return body;
    }

    private static String key(HttpRequest r) {
        byte[] b = r == null ? new byte[0] : r.toByteArray().getBytes();
        return b.length + ":" + Arrays.hashCode(b);
    }

    /**
     * The selection in the order the browser sent it. Burp passes it in table order, which is newest first when Proxy
     * history is sorted that way; the send time (or, failing that, the Proxy history entry) gives the real order.
     */
    List<HttpRequestResponse> chronological(List<HttpRequestResponse> selected) {
        Map<HttpRequestResponse, Long> when = new IdentityHashMap<>();
        List<HttpRequestResponse> missing = new ArrayList<>();
        for (HttpRequestResponse rr : selected) {
            Long t = null;
            try {
                t = rr.timingData().map(d -> d.timeRequestSent().toInstant().toEpochMilli()).orElse(null);
            } catch (RuntimeException e) {
                // not available for this tool's items
            }
            if (t != null) when.put(rr, t);
            else missing.add(rr);
        }
        if (!missing.isEmpty()) {
            Map<String, Long> seen = new HashMap<>();
            List<ProxyHttpRequestResponse> history = api.proxy().history();
            for (int i = Math.max(0, history.size() - 5000); i < history.size(); i++) {
                ProxyHttpRequestResponse h = history.get(i);
                long at = h.time().toInstant().toEpochMilli();
                seen.put(key(h.finalRequest()), at);
                seen.put(key(h.request()), at);
            }
            for (HttpRequestResponse rr : missing) {
                Long t = seen.get(key(rr.request()));
                if (t != null) when.put(rr, t);
            }
        }
        List<HttpRequestResponse> out = new ArrayList<>(selected);
        if (when.size() != selected.size()) return out;  // can't date them all: keep Burp's order
        int down = 0;
        int up = 0;
        for (int i = 1; i < out.size(); i++) {
            int c = Long.compare(when.get(out.get(i - 1)), when.get(out.get(i)));
            if (c > 0) down++;
            else if (c < 0) up++;
        }
        if (down > up) Collections.reverse(out);  // newest-first table: requests sent in the same millisecond keep their order too
        out.sort(Comparator.comparing(when::get));
        return out;
    }

    void showRecordDialog(List<HttpRequestResponse> selected, String lastProject, java.util.function.Consumer<String> rememberProject) {
        Frame owner = api.userInterface().swingUtils().suiteFrame();
        JDialog dialog = new JDialog(owner, "Save as PenRep login flow", false);
        StepsModel model = new StepsModel();
        for (HttpRequestResponse rr : chronological(selected)) {
            if (rr.request() == null || model.rows.size() >= MAX_STEPS) continue;
            StepRow s = new StepRow();
            s.url = rr.request().url();
            s.method = rr.request().method();
            s.request = rr.request().toByteArray().getBytes();
            if (rr.response() != null) {
                s.response = rr.response().toByteArray().getBytes();
                s.status = rr.response().statusCode();
            }
            model.rows.add(s);
        }
        JTable table = new JTable(model);
        table.setFillsViewportHeight(true);
        table.setPreferredScrollableViewportSize(new Dimension(820, 160));
        int[] widths = {30, 60, 330, 50, 230, 150};
        for (int i = 0; i < widths.length; i++) table.getColumnModel().getColumn(i).setPreferredWidth(widths[i]);

        DefaultComboBoxModel<Object> projectModel = new DefaultComboBoxModel<>();
        JComboBox<Object> project = new JComboBox<>(projectModel);
        List<String[]> projects = new ArrayList<>();
        JComboBox<String> role = new JComboBox<>();
        role.setEditable(true);
        role.setSelectedItem("");
        role.setToolTipText("The account this login is for. Type any name (Customer, Teller, Branch manager...) or pick an existing role to replace its flow");
        List<String> existingRoles = new ArrayList<>();
        JLabel roleInfo = new JLabel("Type any name for this account, e.g. Customer, Teller, Admin");
        roleInfo.setForeground(Color.GRAY);
        JButton up = new JButton("Up");
        JButton down = new JButton("Down");
        JButton remove = new JButton("Remove");
        JButton test = new JButton("Test login");
        JButton analyse = new JButton("Analyse with AI");
        analyse.setToolTipText("The AI works out the steps, the values to carry, the session token and whether a person must type a code (passwords are masked)");
        JLabel banner = new JLabel("<html><div style='width:640px'>Click <b>Analyse with AI</b> to have the AI work out this login: the steps it "
                + "needs, the values to carry between them, the session token, and whether a person must type a code.</div></html>");
        banner.setForeground(Color.GRAY);
        banner.setFont(banner.getFont().deriveFont(Font.BOLD));
        JTextArea summary = new JTextArea(3, 60);
        summary.setEditable(false);
        summary.setLineWrap(true);
        summary.setWrapStyleWord(true);
        summary.setOpaque(false);
        JButton save = new JButton("Save");
        JButton close = new JButton("Close");
        JTextArea log = new JTextArea(8, 60);
        log.setEditable(false);
        log.setLineWrap(true);
        log.setText("The steps are in the order the browser sent them. Values carried between steps were found by the built-in "
                + "rules; Analyse with AI refines them and spots one-time codes and blockers (passwords are masked before the AI "
                + "sees anything).\nThe requests (including the password) are stored encrypted in PenRep and shared with the project's testers.\n");
        JLabel status = new JLabel(" ");

        up.addActionListener(e -> {
            int r = table.getSelectedRow();
            if (r > 0) {
                model.rows.add(r - 1, model.rows.remove(r));
                model.fireTableDataChanged();
                table.setRowSelectionInterval(r - 1, r - 1);
            }
        });
        down.addActionListener(e -> {
            int r = table.getSelectedRow();
            if (r >= 0 && r < model.rows.size() - 1) {
                model.rows.add(r + 1, model.rows.remove(r));
                model.fireTableDataChanged();
                table.setRowSelectionInterval(r + 1, r + 1);
            }
        });
        remove.addActionListener(e -> {
            int r = table.getSelectedRow();
            if (r >= 0 && model.rows.size() > 1) {
                model.rows.remove(r);
                model.fireTableDataChanged();
            }
        });

        Supplier<String> projectId = () -> {
            int i = project.getSelectedIndex();
            return i >= 0 && i < projects.size() ? projects.get(i)[0] : null;
        };
        Runnable loadRoles = () -> {
            String pid = projectId.get();
            if (pid == null) return;
            pool.submit(() -> {
                try {
                    List<String> existing = roles(pid);
                    SwingUtilities.invokeLater(() -> {
                        Object typed = role.getEditor().getItem();
                        existingRoles.clear();
                        existingRoles.addAll(existing);
                        role.removeAllItems();
                        for (String r : existing) role.addItem(r);
                        role.setSelectedItem(typed == null ? "" : typed);
                        roleInfo.setText(existing.isEmpty() ? "No roles in this project yet: type any name, e.g. Customer, Teller, Admin"
                                : "Type a new name to add a role, or pick an existing one to replace its flow (" + existing.size() + " saved)");
                    });
                } catch (PenRepClient.PenRepException ex) {
                    SwingUtilities.invokeLater(() -> roleInfo.setText(ex.getMessage()));
                }
            });
        };
        project.addActionListener(e -> loadRoles.run());

        SessionManager.Log out = line -> SwingUtilities.invokeLater(() -> {
            log.append(line + "\n");
            log.setCaretPosition(log.getDocument().getLength());
        });
        Supplier<List<SessionManager.Step>> current = () -> {
            if (table.isEditing()) table.getCellEditor().stopCellEditing();
            List<SessionManager.Step> steps = new ArrayList<>();
            for (StepRow r : model.rows) {
                SessionManager.Step s = new SessionManager.Step();
                s.url = r.url;
                s.request = r.request;
                s.response = r.response;
                s.otp = r.otp;
                steps.add(s);
            }
            return steps;
        };
        RulesModel rules = new RulesModel();
        rules.steps = model.rows;
        JTable ruleTable = new JTable(rules);
        ruleTable.setFillsViewportHeight(true);
        ruleTable.setPreferredScrollableViewportSize(new Dimension(700, 110));
        int[] ruleWidths = {35, 110, 60, 170, 230, 130};
        for (int i = 0; i < ruleWidths.length; i++) ruleTable.getColumnModel().getColumn(i).setPreferredWidth(ruleWidths[i]);
        JButton addRule = new JButton("Add rule...");
        JButton removeRule = new JButton("Remove rule");
        JLabel rulesInfo = new JLabel(" ");
        rulesInfo.setForeground(Color.GRAY);
        Runnable redetect = () -> {
            List<SessionManager.Step> steps = current.get();
            Set<String> off = new HashSet<>();
            List<RuleRow> keep = new ArrayList<>();
            for (RuleRow r : rules.rows) {
                if (!r.rule.enabled) off.add(r.rule.recorded);
                if ((r.rule.manual || r.rule.ai) && model.rows.contains(r.from)) keep.add(r);
            }
            Set<String> kept = new HashSet<>();
            for (RuleRow r : keep) kept.add(r.rule.recorded);
            rules.rows.clear();
            for (Correlation.Rule r : Correlation.detect(steps)) {
                if (kept.contains(r.recorded)) continue;
                RuleRow row = new RuleRow();
                row.rule = r;
                row.from = model.rows.get(r.from - 1);
                r.enabled = !off.contains(r.recorded);
                rules.rows.add(row);
            }
            for (RuleRow r : keep) {
                r.rule.from = model.rows.indexOf(r.from) + 1;
                if (r.rule.manual) Correlation.findUses(r.rule, steps);
                else aiUses(r.rule, steps);
                rules.rows.add(r);
            }
            rules.fireTableDataChanged();
            rulesInfo.setText(rules.rows.isEmpty() ? "No step sends a value from an earlier response." : rules.rows.size()
                    + " value(s) carried between steps; at replay each is taken fresh from its response.");
        };
        Supplier<List<Correlation.Rule>> currentRules = () -> {
            List<Correlation.Rule> list = new ArrayList<>();
            for (RuleRow r : rules.rows) {
                int from = model.rows.indexOf(r.from) + 1;
                if (from <= 0) continue;
                r.rule.from = from;
                list.add(r.rule);
            }
            return list;
        };
        // later: the event can fire while the OTP cell editor is still stopping
        model.addTableModelListener(e -> SwingUtilities.invokeLater(redetect));
        redetect.run();
        addRule.addActionListener(e -> {
            JTextField name = new JTextField(20);
            String[] labels = new String[model.rows.size()];
            for (int i = 0; i < labels.length; i++) labels[i] = (i + 1) + ": " + model.rows.get(i).method + " " + model.rows.get(i).url;
            JComboBox<String> from = new JComboBox<>(labels);
            JTextField regex = new JTextField(40);
            JPanel p = new JPanel(new GridLayout(0, 1, 0, 4));
            p.add(new JLabel("Name (e.g. csrf)"));
            p.add(name);
            p.add(new JLabel("Taken from the response of step"));
            p.add(from);
            p.add(new JLabel("Regex with one capture group, e.g.  data-nonce=\"([^\"]+)\""));
            p.add(regex);
            p.add(new JLabel("Wherever later steps send the recorded value, the fresh one is used."));
            while (JOptionPane.showConfirmDialog(dialog, p, "Add a value rule", JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE) == JOptionPane.OK_OPTION) {
                int idx = from.getSelectedIndex();
                if (idx < 0) return;
                StepRow step = model.rows.get(idx);
                try {
                    Correlation.Rule r = Correlation.manual(name.getText(), idx + 1, regex.getText(), SessionManager.str(step.response));
                    Correlation.findUses(r, current.get());
                    RuleRow row = new RuleRow();
                    row.rule = r;
                    row.from = step;
                    rules.rows.add(row);
                    rules.fireTableDataChanged();
                    out.line("Rule \"" + r.name + "\": recorded value " + Correlation.mask(r.recorded)
                            + (r.usedIn.isEmpty() ? "; no later step sends it, it is kept as a session value (e.g. for X-CSRF-Token headers in retests)" : ", sent in " + r.usedIn));
                    return;
                } catch (IllegalArgumentException ex) {
                    JOptionPane.showMessageDialog(dialog, ex.getMessage(), "Add a value rule", JOptionPane.WARNING_MESSAGE);
                }
            }
        });
        removeRule.addActionListener(e -> {
            int r = ruleTable.getSelectedRow();
            if (r < 0) return;
            RuleRow row = rules.rows.get(r);
            if (!row.rule.manual && !row.rule.ai) {
                row.rule.enabled = false;  // detection would find it again; unticking is the lasting way
                out.line("Detected rules come back when steps change, so \"" + row.rule.name + "\" was unticked instead of removed.");
            } else {
                rules.rows.remove(r);
            }
            rules.fireTableDataChanged();
        });
        Analysis st = new Analysis();
        Runnable showVerdict = () -> {
            Map<String, Object> res = st.result;
            if (res == null) return;
            String verdict = Json.str(res.get("verdict"));
            String head;
            Color color;
            if ("automatic".equals(verdict)) {
                head = "AI: the login replays automatically";
                color = GREEN;
            } else if ("needs_code".equals(verdict)) {
                head = "AI: a person must type a one-time code at each login";
                color = AMBER;
            } else {
                head = "AI: this login can't be replayed automatically";
                color = RED;
            }
            String tail = "";
            if (Boolean.TRUE.equals(st.tested)) {
                tail = " - Test login worked";
                if (color == RED) color = AMBER;
            } else if (Boolean.FALSE.equals(st.tested)) {
                tail = " - but Test login failed, see the log below";
                if (color == GREEN) color = AMBER;
            }
            banner.setForeground(color);
            banner.setText("<html><div style='width:640px'><b>" + html(head + tail) + "</b><br>" + html(Json.str(res.get("reason"))) + "</div></html>");
        };
        Runnable runAnalysis = () -> {
            String pid = projectId.get();
            if (pid == null || model.rows.isEmpty()) {
                banner.setForeground(RED);
                banner.setText("Pick a project first: the AI analysis runs in PenRep.");
                return;
            }
            List<StepRow> snap = new ArrayList<>(model.rows);
            List<Map<String, Object>> body = stepsJson(current.get());
            int run = ++st.run;
            analyse.setEnabled(false);
            banner.setForeground(Color.GRAY);
            banner.setText("AI: analysing the login...");
            summary.setText("");
            out.line("\n--- AI analysis ---");
            pool.submit(() -> {
                Map<String, Object> result = null;
                String error = null;
                try {
                    Map<String, Object> req = new LinkedHashMap<>();
                    req.put("project_id", pid);
                    req.put("steps", body);
                    String m = aiModel.get();
                    if (m != null && !m.isEmpty()) req.put("model", m);
                    String job = client.get().analyzeLoginFlow(req);
                    long deadline = System.currentTimeMillis() + ANALYSIS_TIMEOUT_MS;
                    int shown = 0;
                    while (true) {
                        Map<String, Object> state = client.get().job(job);
                        List<Object> lines = Json.list(state.get("log"));
                        for (; shown < lines.size(); shown++) {
                            Map<String, Object> l = Json.obj(lines.get(shown));
                            out.line(("warning".equals(Json.str(l.get("kind"))) ? "  ! " : "  ") + Json.str(l.get("text")));
                        }
                        String jobStatus = Json.str(state.get("status"));
                        if ("done".equals(jobStatus)) {
                            result = Json.obj(state.get("result"));
                            break;
                        }
                        if ("error".equals(jobStatus)) {
                            error = Json.str(state.get("error"));
                            break;
                        }
                        if (System.currentTimeMillis() > deadline) {
                            error = "the analysis took too long";
                            break;
                        }
                        Thread.sleep(1500);
                    }
                } catch (PenRepClient.PenRepException ex) {
                    error = ex.getMessage();
                } catch (InterruptedException ex) {
                    Thread.currentThread().interrupt();
                    error = "interrupted";
                }
                Map<String, Object> res = result;
                String err = error;
                SwingUtilities.invokeLater(() -> {
                    if (run != st.run) return;
                    analyse.setEnabled(true);
                    analyse.setText("Analyse again with AI");
                    if (err != null) {
                        banner.setForeground(Color.GRAY);
                        banner.setText("<html><div style='width:640px'><b>AI analysis unavailable</b><br>" + html(err)
                                + ". The values below were found by the built-in rules: check them, then click Test login.</div></html>");
                        out.line("AI analysis failed: " + err);
                        return;
                    }
                    applyAnalysis(res, snap, model, rules, out);
                    st.result = res;
                    st.tested = null;
                    showVerdict.run();
                    StringBuilder text = new StringBuilder(Json.str(res.get("summary")));
                    String session = Json.str(Json.obj(res.get("session")).get("label"));
                    if (!session.isEmpty()) text.append(text.length() > 0 ? "\n" : "").append("Session: ").append(session);
                    for (Object w : Json.list(res.get("warnings"))) text.append("\nCheck: ").append(Json.str(w));
                    summary.setText(text.toString());
                    summary.setCaretPosition(0);
                    redetect.run();
                    // after the table listener's own redetect
                    if ("automatic".equals(Json.str(res.get("verdict")))) SwingUtilities.invokeLater(test::doClick);
                    else if ("needs_code".equals(Json.str(res.get("verdict")))) out.line("Click Test login to try it: PenRep will ask you for a new code.");
                });
            });
        };
        analyse.addActionListener(e -> runAnalysis.run());
        test.addActionListener(e -> {
            if (!test.isEnabled()) return;
            List<SessionManager.Step> steps = current.get();
            List<Correlation.Rule> ruleList = currentRules.get();
            String print = fingerprint(model.rows, rules.rows);
            String name = String.valueOf(role.getEditor().getItem()).trim();
            test.setEnabled(false);
            out.line("\n--- Test login ---");
            pool.submit(() -> {
                boolean ok = false;
                try {
                    SessionManager.Session s = SessionManager.replay(steps, ruleList, sender, otpPrompt(dialog, name), out);
                    String bearer = s.bearer();
                    if (s.isEmpty()) {
                        out.line("FAILED: the login returned no cookies or tokens.");
                    } else {
                        ok = true;
                        out.line("OK: " + s.cookieCount() + " cookie(s)" + (bearer != null ? ", a bearer token" : "")
                                + (s.values.isEmpty() ? "" : ", values: " + String.join(", ", s.values.keySet())));
                    }
                    if (bearer != null) {
                        Long exp = SessionManager.jwtExp(bearer);
                        if (exp != null) out.line("The token is valid for about " + Math.max(0, (exp - System.currentTimeMillis() / 1000) / 60) + " min");
                    }
                } catch (SessionManager.FlowException ex) {
                    out.line("FAILED: " + ex.getMessage());
                } finally {
                    boolean worked = ok;
                    SwingUtilities.invokeLater(() -> {
                        test.setEnabled(true);
                        st.tested = worked;
                        st.verified = worked ? print : null;
                        showVerdict.run();
                    });
                }
            });
        });
        save.addActionListener(e -> {
            String pid = projectId.get();
            String name = String.valueOf(role.getEditor().getItem()).trim();
            if (pid == null || name.isEmpty()) {
                status.setForeground(new Color(0xC0392B));
                status.setText(pid == null ? "Pick a project." : "Type a role name for this account (e.g. Customer).");
                if (pid != null) role.getEditor().getEditorComponent().requestFocusInWindow();
                return;
            }
            String same = existingRoles.stream().filter(r -> r.equalsIgnoreCase(name)).findFirst().orElse(null);
            if (same != null && JOptionPane.showConfirmDialog(dialog, "The project already has a login flow for \"" + same
                    + "\". Replace it with this one?", "Save as PenRep login flow", JOptionPane.YES_NO_OPTION) != JOptionPane.YES_OPTION) return;
            List<SessionManager.Step> steps = current.get();
            List<Map<String, Object>> body = stepsJson(steps);
            List<Map<String, Object>> ruleBody = new ArrayList<>();
            for (Correlation.Rule r : currentRules.get()) ruleBody.add(r.toJson());
            Map<String, Object> flow = new LinkedHashMap<>();
            flow.put("role", name);
            flow.put("steps", body);
            flow.put("rules", ruleBody);
            boolean verified = st.verified != null && st.verified.equals(fingerprint(model.rows, rules.rows));
            if (st.result != null) {
                String verdict = Json.str(st.result.get("verdict"));
                if ("not_replayable".equals(verdict) && !verified && JOptionPane.showConfirmDialog(dialog,
                        "The AI found this login can't be replayed automatically:\n" + Json.str(st.result.get("reason"))
                                + "\n\nRetests will not use it until a Test login works. Save anyway?",
                        "Save as PenRep login flow", JOptionPane.YES_NO_OPTION, JOptionPane.WARNING_MESSAGE) != JOptionPane.YES_OPTION) return;
                Map<String, Object> analysis = new LinkedHashMap<>();
                analysis.put("verdict", verdict);
                analysis.put("reason", cut(Json.str(st.result.get("reason")), 300));
                analysis.put("summary", cut(Json.str(st.result.get("summary")), 1500));
                analysis.put("session", cut(Json.str(Json.obj(st.result.get("session")).get("label")), 300));
                analysis.put("verified", verified);
                flow.put("analysis", analysis);
            }
            save.setEnabled(false);
            status.setForeground(Color.GRAY);
            status.setText("Saving...");
            pool.submit(() -> {
                String msg;
                boolean ok;
                try {
                    client.get().saveLoginFlow(pid, flow);
                    forget(pid, name);
                    rememberProject.accept(pid);
                    msg = "Saved login flow \"" + name + "\" (" + steps.size() + " steps, " + ruleBody.size()
                            + " carried value(s)" + (verified ? ", tested" : "") + "). Pick this role in Send to PenRep to retest with it.";
                    ok = true;
                } catch (PenRepClient.PenRepException ex) {
                    msg = ex.getMessage();
                    ok = false;
                }
                String m = msg;
                boolean success = ok;
                SwingUtilities.invokeLater(() -> {
                    save.setEnabled(true);
                    status.setForeground(success ? new Color(0x1E8449) : new Color(0xC0392B));
                    status.setText(m);
                    if (success) loadRoles.run();
                });
            });
        });
        close.addActionListener(e -> dialog.dispose());

        JPanel form = new JPanel(new GridBagLayout());
        form.setBorder(BorderFactory.createEmptyBorder(12, 12, 6, 12));
        GridBagConstraints c = new GridBagConstraints();
        c.gridx = 0;
        c.gridy = 0;
        c.anchor = GridBagConstraints.WEST;
        c.insets = new Insets(4, 0, 0, 8);
        form.add(new JLabel("Project"), c);
        c.gridx = 1;
        c.weightx = 1;
        c.fill = GridBagConstraints.HORIZONTAL;
        form.add(project, c);
        c.gridx = 0;
        c.gridy++;
        c.weightx = 0;
        c.fill = GridBagConstraints.NONE;
        form.add(new JLabel("Role"), c);
        c.gridx = 1;
        c.fill = GridBagConstraints.HORIZONTAL;
        form.add(role, c);
        c.gridy++;
        form.add(roleInfo, c);
        c.gridx = 0;
        c.gridy++;
        c.gridwidth = 2;
        c.insets = new Insets(12, 0, 0, 0);
        JPanel aiRow = new JPanel(new BorderLayout(12, 0));
        aiRow.setOpaque(false);
        aiRow.add(banner, BorderLayout.CENTER);
        aiRow.add(analyse, BorderLayout.EAST);
        form.add(aiRow, c);
        c.gridy++;
        c.insets = new Insets(4, 0, 0, 0);
        form.add(summary, c);
        c.gridy++;
        c.insets = new Insets(10, 0, 0, 0);
        form.add(new JLabel("Steps - in the order the browser sent them"), c);
        c.gridy++;
        c.weighty = 1;
        c.fill = GridBagConstraints.BOTH;
        c.insets = new Insets(4, 0, 0, 0);
        form.add(new JScrollPane(table), c);
        JPanel stepButtons = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 0));
        stepButtons.setOpaque(false);
        stepButtons.add(up);
        stepButtons.add(Box.createHorizontalStrut(6));
        stepButtons.add(down);
        stepButtons.add(Box.createHorizontalStrut(6));
        stepButtons.add(remove);
        c.gridy++;
        c.weighty = 0;
        c.fill = GridBagConstraints.HORIZONTAL;
        form.add(stepButtons, c);
        c.gridy++;
        c.insets = new Insets(10, 0, 0, 0);
        form.add(new JLabel("Values carried between steps (CSRF tokens, nonces, state...) - untick a value that should be sent as recorded"), c);
        c.gridy++;
        c.weighty = 0.6;
        c.fill = GridBagConstraints.BOTH;
        c.insets = new Insets(4, 0, 0, 0);
        form.add(new JScrollPane(ruleTable), c);
        JPanel ruleButtons = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 0));
        ruleButtons.setOpaque(false);
        ruleButtons.add(addRule);
        ruleButtons.add(Box.createHorizontalStrut(6));
        ruleButtons.add(removeRule);
        ruleButtons.add(Box.createHorizontalStrut(12));
        ruleButtons.add(rulesInfo);
        c.gridy++;
        c.weighty = 0;
        c.fill = GridBagConstraints.HORIZONTAL;
        form.add(ruleButtons, c);
        c.gridy++;
        c.weighty = 1;
        c.fill = GridBagConstraints.BOTH;
        c.insets = new Insets(10, 0, 0, 0);
        form.add(new JScrollPane(log), c);
        c.gridy++;
        c.weighty = 0;
        c.fill = GridBagConstraints.HORIZONTAL;
        c.insets = new Insets(6, 0, 0, 0);
        form.add(status, c);
        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT));
        buttons.add(test);
        buttons.add(close);
        buttons.add(save);
        dialog.getContentPane().add(form, BorderLayout.CENTER);
        dialog.getContentPane().add(buttons, BorderLayout.SOUTH);

        pool.submit(() -> {
            try {
                List<String[]> items = new ArrayList<>();
                for (Object o : Json.list(client.get().projects().get("projects"))) {
                    Map<String, Object> p = Json.obj(o);
                    String code = Json.str(p.get("code"));
                    items.add(new String[]{Json.str(p.get("id")), (code.isEmpty() ? "" : "[" + code + "] ") + Json.str(p.get("name"))});
                }
                SwingUtilities.invokeLater(() -> {
                    projects.addAll(items);
                    int pick = 0;
                    for (int i = 0; i < items.size(); i++) {
                        projectModel.addElement(items.get(i)[1]);
                        if (items.get(i)[0].equals(lastProject)) pick = i;
                    }
                    if (!items.isEmpty()) {
                        project.setSelectedIndex(pick);
                    } else {
                        banner.setForeground(Color.GRAY);
                        banner.setText("No project you can test: the AI analysis needs one.");
                    }
                });
            } catch (PenRepClient.PenRepException ex) {
                SwingUtilities.invokeLater(() -> {
                    status.setForeground(new Color(0xC0392B));
                    status.setText("Could not load projects: " + ex.getMessage());
                    banner.setForeground(Color.GRAY);
                    banner.setText("AI analysis unavailable: PenRep could not be reached. The values below were found by the built-in rules.");
                });
            }
        });

        api.userInterface().applyThemeToComponent(dialog);
        dialog.pack();
        dialog.setMinimumSize(dialog.getSize());
        dialog.setLocationRelativeTo(owner);
        dialog.setVisible(true);
    }

    private static String cut(String s, int max) {
        return s.length() <= max ? s : s.substring(0, max);
    }

    /** Puts the AI's findings into the dialog: step purposes, one-time codes, carried values and steps that are not needed. */
    private static void applyAnalysis(Map<String, Object> res, List<StepRow> snap, StepsModel model, RulesModel rules, SessionManager.Log out) {
        for (Object o : Json.list(res.get("steps"))) {
            Map<String, Object> m = Json.obj(o);
            int i = num(m.get("step"));
            if (i >= 1 && i <= snap.size()) snap.get(i - 1).purpose = Json.str(m.get("purpose"));
        }
        for (Object o : Json.list(res.get("codes"))) {
            Map<String, Object> m = Json.obj(o);
            int i = num(m.get("step"));
            if (i < 1 || i > snap.size() || !model.rows.contains(snap.get(i - 1))) continue;
            StepRow s = snap.get(i - 1);
            String recorded = Json.str(m.get("recorded"));
            String label = Json.str(m.get("label"));
            int pos = model.rows.indexOf(s) + 1;
            if (!s.otp.isEmpty()) {
                out.line("Step " + pos + " uses a " + label + ": PenRep will ask for a new one at each login.");
            } else if (!recorded.isEmpty()) {
                s.otp = recorded;
                out.line("Step " + pos + " sends a " + label + " (" + recorded + "): PenRep will ask for a new one at each login.");
            } else {
                out.line("Step " + pos + " needs a " + label + ", but the code was not found in the request: type the code that was used in the One-time code column.");
            }
        }
        for (Object o : Json.list(res.get("blockers"))) {
            Map<String, Object> m = Json.obj(o);
            int i = num(m.get("step"));
            String note = Json.str(m.get("note"));
            out.line("Blocker" + (i > 0 ? " at step " + i : "") + ": " + Json.str(m.get("label")) + (note.isEmpty() ? "" : " - " + note));
        }
        Set<String> manual = new HashSet<>();
        for (RuleRow r : rules.rows) {
            if (r.rule.manual) manual.add(r.rule.recorded);
        }
        rules.rows.removeIf(r -> r.rule.ai);
        for (Object o : Json.list(res.get("rules"))) {
            Correlation.Rule r = Correlation.Rule.fromJson(Json.obj(o));
            r.ai = true;
            if (r.from < 1 || r.from > snap.size() || manual.contains(r.recorded) || !model.rows.contains(snap.get(r.from - 1))) continue;
            RuleRow row = new RuleRow();
            row.rule = r;
            row.from = snap.get(r.from - 1);
            rules.rows.add(row);
        }
        List<StepRow> drop = new ArrayList<>();
        for (Object o : Json.list(res.get("steps"))) {
            Map<String, Object> m = Json.obj(o);
            int i = num(m.get("step"));
            if (!Boolean.TRUE.equals(m.get("removable")) || i < 1 || i > snap.size()) continue;
            StepRow s = snap.get(i - 1);
            if (model.rows.contains(s) && model.rows.size() - drop.size() > 1) drop.add(s);
        }
        for (StepRow s : drop) {
            out.line("Removed step " + (model.rows.indexOf(s) + 1) + " (" + s.method + " " + s.url + "): not needed to log in"
                    + (s.purpose.isEmpty() ? "" : " - " + s.purpose));
        }
        model.rows.removeAll(drop);
        model.fireTableDataChanged();
    }
}
