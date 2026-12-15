package com.penrep;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;
import burp.api.montoya.ui.editor.EditorOptions;
import burp.api.montoya.ui.editor.HttpRequestEditor;
import burp.api.montoya.ui.editor.HttpResponseEditor;

import javax.swing.*;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.DefaultTableCellRenderer;
import java.awt.*;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.function.Consumer;
import java.util.function.Supplier;
import java.util.regex.Pattern;

/**
 * Run checklist: PenRep's AI checks the project's checklist controls against Burp traffic.
 * Passive controls are judged from captured traffic (nothing is sent to the target). Active controls get proposed probe
 * requests; only the probes the tester approves (and may edit) are sent, then the AI judges the responses.
 * Nothing is recorded in PenRep until the tester ticks the verdicts to keep and clicks Record.
 */
final class ChecklistRunner {
    static final int MAX_TRAFFIC = 40;
    static final int MAX_MESSAGE = 64 * 1024;
    static final int MAX_EVIDENCE = 5;
    static final String NO_RECORD = "-";
    private static final long JOB_TIMEOUT_MS = 15 * 60 * 1000;
    private static final Color RED = new Color(0xC0392B);
    private static final Color GREEN = new Color(0x1E8449);
    private static final Color AMBER = new Color(0xB9770E);
    private static final Pattern STATIC = Pattern.compile(
            "(?i).*\\.(png|jpe?g|gif|svg|ico|webp|bmp|avif|woff2?|ttf|eot|otf|css|map|mp4|mp3|webm|wav|pdf|zip|gz)$");
    private static final Pattern ID_SEGMENT = Pattern.compile(
            "/(\\d+|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[0-9a-fA-F]{24,})(?=/|$)");

    private final MontoyaApi api;
    private final ExecutorService pool;
    private final Supplier<PenRepClient> client;
    private final Supplier<String> lastProject;
    private final Consumer<String> rememberProject;
    private final Supplier<String> model;

    ChecklistRunner(MontoyaApi api, ExecutorService pool, Supplier<PenRepClient> client, Supplier<String> lastProject,
                    Consumer<String> rememberProject, Supplier<String> model) {
        this.api = api;
        this.pool = pool;
        this.client = client;
        this.lastProject = lastProject;
        this.rememberProject = rememberProject;
        this.model = model;
    }

    // ---------- rows ----------
    static final class Control {
        String checklistId = "";
        String checklist = "";
        String id = "";
        String title = "";
        String section = "";
        String mode = "";
        String safety = "";
        String status = "not_tested";
        boolean run;
    }

    static final class Probe {
        String checklistId = "";
        String controlId = "";
        String title = "";
        String safety = "";
        String purpose = "";
        String url = "";
        String request = "";
        byte[] edited;
        HttpService service;
        boolean approved;
        HttpRequestResponse sent;
        String result = "";

        byte[] raw() {
            return fixRequest(edited != null ? edited : request.getBytes(StandardCharsets.UTF_8));
        }
    }

    static final class Verdict {
        String checklistId = "";
        String controlId = "";
        String title = "";
        String verdict = "inconclusive";
        String reasoning = "";
        String status = "not_tested";
        String templateId;
        String vulnerability = "";
        String caption = "";
        List<String> hlRequest = new ArrayList<>();
        List<String> hlResponse = new ArrayList<>();
        final List<HttpRequestResponse> evidence = new ArrayList<>();
        boolean record;
        String recordAs = NO_RECORD;
        String outcome = "";
    }

    // ---------- pure logic ----------
    /** Method + URL without query, with numeric / UUID / hex-id path segments generalised, to pick one request per endpoint. */
    static String endpointKey(String method, String url) {
        String u = url == null ? "" : url;
        int q = u.indexOf('?');
        if (q >= 0) u = u.substring(0, q);
        int h = u.indexOf('#');
        if (h >= 0) u = u.substring(0, h);
        return (method == null ? "" : method.toUpperCase(Locale.ROOT)) + " " + ID_SEGMENT.matcher(u).replaceAll("/{id}");
    }

    static boolean isStatic(String url) {
        String u = url == null ? "" : url;
        int q = u.indexOf('?');
        return STATIC.matcher(q >= 0 ? u.substring(0, q) : u).matches();
    }

    /** Indexes of the requests to send (input newest first): one per endpoint, no static files, at most max. */
    static List<Integer> pickTraffic(List<String> methods, List<String> urls, int max) {
        List<Integer> out = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        for (int i = 0; i < urls.size() && out.size() < max; i++) {
            if (isStatic(urls.get(i))) continue;
            if (seen.add(endpointKey(methods.get(i), urls.get(i)))) out.add(i);
        }
        return out;
    }

    /**
     * Makes a raw request sendable: CRLF header lines, HTTP/1.1, no Transfer-Encoding and a correct Content-Length (the AI
     * and the tester's edits do not keep it in sync with the body).
     */
    static byte[] fixRequest(byte[] raw) {
        String s = SessionManager.str(raw);
        while (s.startsWith("\r\n") || s.startsWith("\n")) s = s.substring(s.indexOf('\n') + 1);
        int crlf = s.indexOf("\r\n\r\n");
        int lf = s.indexOf("\n\n");
        int cut = crlf;
        int skip = 4;
        if (cut < 0 || (lf >= 0 && lf < cut)) {
            cut = lf;
            skip = 2;
        }
        String head = cut < 0 ? s : s.substring(0, cut);
        String body = cut < 0 ? "" : s.substring(cut + skip);
        List<String> lines = new ArrayList<>();
        for (String line : head.split("\r?\n")) {
            String l = line.toLowerCase(Locale.ROOT);
            if (line.isEmpty() || l.startsWith("content-length:") || l.startsWith("transfer-encoding:")) continue;
            lines.add(lines.isEmpty() ? line.replaceFirst("(?i)\\s+HTTP/2(\\.0)?\\s*$", " HTTP/1.1") : line);
        }
        String method = lines.isEmpty() ? "" : lines.get(0).split(" ", 2)[0].toUpperCase(Locale.ROOT);
        if (!body.isEmpty() || Set.of("POST", "PUT", "PATCH").contains(method)) lines.add("Content-Length: " + body.length());
        return SessionManager.bytes(String.join("\r\n", lines) + "\r\n\r\n" + body);
    }

    static byte[] trim(byte[] message, int max) {
        if (message == null || message.length <= max) return message;
        byte[] out = new byte[max];
        System.arraycopy(message, 0, out, 0, max);
        return out;
    }

    static boolean defaultRecord(String verdict, String status) {
        return ("pass".equals(verdict) || "fail".equals(verdict)) && "not_tested".equals(status);
    }

    static String defaultRecordAs(String verdict) {
        return "pass".equals(verdict) || "fail".equals(verdict) ? verdict : NO_RECORD;
    }

    static String statusLabel(String s) {
        switch (s == null ? "" : s) {
            case "pass": return "Pass";
            case "fail": return "Fail";
            case "na": return "N/A";
            case "not_tested": return "Not tested";
            default: return s;
        }
    }

    static Verdict verdict(Map<String, Object> v, List<HttpRequestResponse> numbered) {
        Verdict out = new Verdict();
        out.checklistId = Json.str(v.get("checklist_id"));
        out.controlId = Json.str(v.get("control_id"));
        out.title = Json.str(v.get("title"));
        out.verdict = Json.str(v.get("verdict"));
        out.reasoning = Json.str(v.get("reasoning"));
        out.status = Json.str(v.get("status"));
        String t = Json.str(v.get("template_id"));
        out.templateId = t.isEmpty() ? null : t;
        out.vulnerability = Json.str(v.get("vulnerability"));
        out.caption = Json.str(v.get("caption"));
        for (Object o : Json.list(v.get("highlight_request"))) out.hlRequest.add(Json.str(o));
        for (Object o : Json.list(v.get("highlight_response"))) out.hlResponse.add(Json.str(o));
        for (Object o : Json.list(v.get("exchanges"))) {
            int n = o instanceof Number ? ((Number) o).intValue() : -1;
            if (n >= 1 && n <= numbered.size() && numbered.get(n - 1) != null && out.evidence.size() < MAX_EVIDENCE
                    && !out.evidence.contains(numbered.get(n - 1))) out.evidence.add(numbered.get(n - 1));
        }
        out.record = defaultRecord(out.verdict, out.status);
        out.recordAs = defaultRecordAs(out.verdict);
        return out;
    }

    static Map<String, Object> item(String url, byte[] request, byte[] response, int max) {
        Base64.Encoder b64 = Base64.getEncoder();
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("url", url);
        m.put("request_b64", b64.encodeToString(trim(request, max)));
        if (response != null) m.put("response_b64", b64.encodeToString(trim(response, max)));
        return m;
    }

    private static Map<String, Object> item(HttpRequestResponse rr, int max) {
        return item(rr.request().url(), rr.request().toByteArray().getBytes(),
                rr.response() == null ? null : rr.response().toByteArray().getBytes(), max);
    }

    // ---------- jobs ----------
    interface Log {
        void line(String kind, String text);
    }

    private Map<String, Object> runJob(PenRepClient c, String action, Map<String, Object> body, Log log)
            throws PenRepClient.PenRepException, InterruptedException {
        String job = c.checklistJob(action, body);
        long deadline = System.currentTimeMillis() + JOB_TIMEOUT_MS;
        int shown = 0;
        while (System.currentTimeMillis() < deadline) {
            Map<String, Object> state = c.job(job);
            List<Object> lines = Json.list(state.get("log"));
            for (; shown < lines.size(); shown++) {
                Map<String, Object> e = Json.obj(lines.get(shown));
                log.line(Json.str(e.get("kind")), Json.str(e.get("text")));
            }
            String status = Json.str(state.get("status"));
            if ("done".equals(status)) return Json.obj(state.get("result"));
            if ("error".equals(status)) throw new PenRepClient.PenRepException(Json.str(state.get("error")));
            Thread.sleep(1500);
        }
        throw new PenRepClient.PenRepException("PenRep is still working on it; try again in a minute.");
    }

    /** Newest first: one request per endpoint from Proxy history, in Burp's target scope when a scope is set. */
    private List<HttpRequestResponse> proxyTraffic(Log log) {
        List<ProxyHttpRequestResponse> history = api.proxy().history();
        List<ProxyHttpRequestResponse> withResponse = new ArrayList<>();
        for (int i = history.size() - 1; i >= 0; i--) {
            ProxyHttpRequestResponse h = history.get(i);
            if (h.hasResponse() && h.finalRequest() != null) withResponse.add(h);
        }
        List<ProxyHttpRequestResponse> inScope = new ArrayList<>();
        for (ProxyHttpRequestResponse h : withResponse) {
            if (api.scope().isInScope(h.finalRequest().url())) inScope.add(h);
        }
        List<ProxyHttpRequestResponse> source = inScope;
        if (inScope.isEmpty()) {
            source = withResponse;
            if (!withResponse.isEmpty()) log.line("step", "Nothing in Burp's target scope: using all Proxy history. Add the target to the scope to leave third-party traffic out.");
        }
        List<String> methods = new ArrayList<>();
        List<String> urls = new ArrayList<>();
        for (ProxyHttpRequestResponse h : source) {
            methods.add(h.finalRequest().method());
            urls.add(h.finalRequest().url());
        }
        List<HttpRequestResponse> out = new ArrayList<>();
        for (int i : pickTraffic(methods, urls, MAX_TRAFFIC)) {
            ProxyHttpRequestResponse h = source.get(i);
            HttpResponse resp = h.originalResponse() != null ? h.originalResponse() : h.response();
            out.add(HttpRequestResponse.httpRequestResponse(h.finalRequest(), resp));
        }
        return out;
    }

    private static List<HttpRequestResponse> selectedTraffic(List<HttpRequestResponse> selected) {
        List<String> methods = new ArrayList<>();
        List<String> urls = new ArrayList<>();
        List<HttpRequestResponse> usable = new ArrayList<>();
        for (HttpRequestResponse rr : selected) {
            if (rr == null || rr.request() == null) continue;
            usable.add(rr);
            methods.add(rr.request().method());
            urls.add(rr.request().url());
        }
        List<HttpRequestResponse> out = new ArrayList<>();
        for (int i : pickTraffic(methods, urls, MAX_TRAFFIC)) out.add(usable.get(i));
        return out;
    }

    // ---------- table model ----------
    private interface Getter<T> {
        Object get(T row, int col);
    }

    private interface Setter<T> {
        void set(T row, int col, Object value);
    }

    private static final class Grid<T> extends AbstractTableModel {
        private static final long serialVersionUID = 1L;
        final List<T> rows = new ArrayList<>();
        private final String[] cols;
        private final Getter<T> getter;
        private final Setter<T> setter;
        private final Set<Integer> editable;
        private final Set<Integer> booleans;

        Grid(String[] cols, Getter<T> getter, Setter<T> setter, Set<Integer> editable, Set<Integer> booleans) {
            this.cols = cols;
            this.getter = getter;
            this.setter = setter;
            this.editable = editable;
            this.booleans = booleans;
        }

        @Override
        public int getRowCount() {
            return rows.size();
        }

        @Override
        public int getColumnCount() {
            return cols.length;
        }

        @Override
        public String getColumnName(int c) {
            return cols[c];
        }

        @Override
        public Class<?> getColumnClass(int c) {
            return booleans.contains(c) ? Boolean.class : String.class;
        }

        @Override
        public boolean isCellEditable(int r, int c) {
            return editable.contains(c);
        }

        @Override
        public Object getValueAt(int r, int c) {
            return getter.get(rows.get(r), c);
        }

        @Override
        public void setValueAt(Object v, int r, int c) {
            setter.set(rows.get(r), c, v);
            fireTableRowsUpdated(r, r);
        }
    }

    private static final class ProjectItem {
        final String id;
        final String label;

        ProjectItem(String id, String label) {
            this.id = id;
            this.label = label;
        }

        @Override
        public String toString() {
            return label;
        }
    }

    private static JTable table(AbstractTableModel m, int[] widths, int height) {
        JTable t = new JTable(m);
        t.setFillsViewportHeight(true);
        t.setRowHeight(Math.max(t.getRowHeight(), 22));
        t.setPreferredScrollableViewportSize(new Dimension(900, height));
        for (int i = 0; i < widths.length; i++) t.getColumnModel().getColumn(i).setPreferredWidth(widths[i]);
        return t;
    }

    private static DefaultTableCellRenderer colored() {
        return new DefaultTableCellRenderer() {
            private static final long serialVersionUID = 1L;

            @Override
            public Component getTableCellRendererComponent(JTable t, Object v, boolean sel, boolean focus, int r, int c) {
                Component comp = super.getTableCellRendererComponent(t, v, sel, focus, r, c);
                String s = v == null ? "" : v.toString().toLowerCase(Locale.ROOT);
                if (!sel) {
                    comp.setForeground(s.startsWith("fail") || s.startsWith("intrusive") || s.startsWith("error") ? RED
                            : s.startsWith("pass") ? GREEN : s.startsWith("inconclusive") || s.startsWith("active") ? AMBER : t.getForeground());
                }
                return comp;
            }
        };
    }

    private static JPanel flow(Component... parts) {
        JPanel p = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        p.setOpaque(false);
        for (Component c : parts) p.add(c);
        return p;
    }

    // ---------- UI ----------
    /** Opens the runner. selected: the requests right-clicked in Burp (empty = use Proxy history). */
    void show(List<HttpRequestResponse> selected) {
        Frame owner = api.userInterface().swingUtils().suiteFrame();
        JDialog dialog = new JDialog(owner, "PenRep: run checklist", false);
        List<HttpRequestResponse> picked = selected == null ? List.of() : selected;

        // project
        List<ProjectItem> allProjects = new ArrayList<>();
        DefaultListModel<ProjectItem> projectModel = new DefaultListModel<>();
        JList<ProjectItem> projects = new JList<>(projectModel);
        projects.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        projects.setVisibleRowCount(3);
        JTextField search = new JTextField();
        search.setToolTipText("Type to filter projects by name or code");
        JComboBox<String> source = new JComboBox<>();
        if (!picked.isEmpty()) source.addItem("Selected requests (" + selectedTraffic(picked).size() + " endpoint(s))");
        source.addItem("Proxy history: newest request per endpoint, in target scope (max " + MAX_TRAFFIC + ")");
        String m0 = model.get();
        JLabel modelInfo = new JLabel("AI model: " + (m0.isEmpty() ? "server default" : m0) + " (change it in the PenRep tab)");
        modelInfo.setForeground(Color.GRAY);

        // controls tab
        Grid<Control> controls = new Grid<>(new String[]{"Run", "Control", "Title", "Mode", "Safety", "Status", "Checklist"},
                (r, c) -> {
                    switch (c) {
                        case 0: return r.run;
                        case 1: return r.id;
                        case 2: return r.title;
                        case 3: return r.mode;
                        case 4: return r.safety;
                        case 5: return statusLabel(r.status);
                        default: return r.checklist;
                    }
                }, (r, c, v) -> r.run = Boolean.TRUE.equals(v), Set.of(0), Set.of(0));
        JTable controlTable = table(controls, new int[]{40, 110, 380, 70, 75, 80, 140}, 260);
        controlTable.getColumnModel().getColumn(3).setCellRenderer(colored());
        controlTable.getColumnModel().getColumn(4).setCellRenderer(colored());
        controlTable.getColumnModel().getColumn(5).setCellRenderer(colored());
        JButton tickPassive = new JButton("Untested passive");
        JButton tickActive = new JButton("Untested active");
        JButton tickNone = new JButton("None");
        JButton run = new JButton("Run");
        JLabel controlsInfo = new JLabel("Pick a project.");
        controlsInfo.setForeground(Color.GRAY);
        JPanel controlsTab = new JPanel(new BorderLayout(0, 6));
        controlsTab.add(new JLabel("Passive controls are judged from the traffic only. Active controls get probe requests that you approve before anything is sent."), BorderLayout.NORTH);
        controlsTab.add(new JScrollPane(controlTable), BorderLayout.CENTER);
        JPanel controlsBottom = new JPanel(new BorderLayout());
        controlsBottom.add(flow(new JLabel("Tick:"), tickPassive, tickActive, tickNone, controlsInfo), BorderLayout.WEST);
        controlsBottom.add(flow(run), BorderLayout.EAST);
        controlsTab.add(controlsBottom, BorderLayout.SOUTH);

        // probes tab
        Grid<Probe> probes = new Grid<>(new String[]{"Send", "Control", "Safety", "Purpose", "Result"},
                (r, c) -> {
                    switch (c) {
                        case 0: return r.approved;
                        case 1: return r.controlId;
                        case 2: return r.safety;
                        case 3: return r.purpose;
                        default: return r.result;
                    }
                }, (r, c, v) -> r.approved = Boolean.TRUE.equals(v), Set.of(0), Set.of(0));
        JTable probeTable = table(probes, new int[]{45, 110, 75, 520, 150}, 150);
        probeTable.getColumnModel().getColumn(2).setCellRenderer(colored());
        HttpRequestEditor probeReq = api.userInterface().createHttpRequestEditor();
        HttpResponseEditor probeResp = api.userInterface().createHttpResponseEditor(EditorOptions.READ_ONLY);
        JSplitPane probeEditors = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, probeReq.uiComponent(), probeResp.uiComponent());
        probeEditors.setResizeWeight(0.5);
        JButton approveSafe = new JButton("Approve all non-intrusive");
        JButton sendProbes = new JButton("Send approved and evaluate");
        JButton probeRepeater = new JButton("Open in Repeater");
        JLabel probesInfo = new JLabel("Run the checklist with active controls ticked to get probes. You can edit a probe's request before sending it.");
        probesInfo.setForeground(Color.GRAY);
        JPanel probesTab = new JPanel(new BorderLayout(0, 6));
        JSplitPane probeSplit = new JSplitPane(JSplitPane.VERTICAL_SPLIT, new JScrollPane(probeTable), probeEditors);
        probeSplit.setResizeWeight(0.4);
        probesTab.add(probesInfo, BorderLayout.NORTH);
        probesTab.add(probeSplit, BorderLayout.CENTER);
        JPanel probesBottom = new JPanel(new BorderLayout());
        probesBottom.add(flow(approveSafe, probeRepeater), BorderLayout.WEST);
        probesBottom.add(flow(sendProbes), BorderLayout.EAST);
        probesTab.add(probesBottom, BorderLayout.SOUTH);

        // results tab
        Grid<Verdict> results = new Grid<>(new String[]{"Record", "Control", "Title", "AI verdict", "Record as", "Current", "Outcome"},
                (r, c) -> {
                    switch (c) {
                        case 0: return r.record;
                        case 1: return r.controlId;
                        case 2: return r.title;
                        case 3: return r.verdict;
                        case 4: return r.recordAs;
                        case 5: return statusLabel(r.status);
                        default: return r.outcome;
                    }
                }, (r, c, v) -> {
                    if (c == 0) r.record = Boolean.TRUE.equals(v);
                    if (c == 4 && v != null) {
                        r.recordAs = v.toString();
                        r.record = !NO_RECORD.equals(r.recordAs);
                    }
                }, Set.of(0, 4), Set.of(0));
        JTable resultTable = table(results, new int[]{50, 110, 330, 85, 75, 75, 220}, 170);
        resultTable.getColumnModel().getColumn(3).setCellRenderer(colored());
        resultTable.getColumnModel().getColumn(4).setCellEditor(new DefaultCellEditor(new JComboBox<>(new String[]{NO_RECORD, "pass", "fail", "na"})));
        resultTable.getColumnModel().getColumn(4).setCellRenderer(colored());
        JTextArea reasoning = new JTextArea(3, 60);
        reasoning.setEditable(false);
        reasoning.setLineWrap(true);
        reasoning.setWrapStyleWord(true);
        JComboBox<String> evidenceBox = new JComboBox<>();
        HttpRequestEditor evReq = api.userInterface().createHttpRequestEditor(EditorOptions.READ_ONLY);
        HttpResponseEditor evResp = api.userInterface().createHttpResponseEditor(EditorOptions.READ_ONLY);
        JSplitPane evEditors = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, evReq.uiComponent(), evResp.uiComponent());
        evEditors.setResizeWeight(0.5);
        JButton record = new JButton("Record ticked in PenRep");
        JLabel resultsInfo = new JLabel("Ticked rows are recorded; a Fail with evidence becomes a finding (or is added to the control's existing finding).");
        resultsInfo.setForeground(Color.GRAY);
        JPanel detail = new JPanel(new BorderLayout(0, 4));
        detail.add(new JScrollPane(reasoning), BorderLayout.NORTH);
        detail.add(evEditors, BorderLayout.CENTER);
        detail.add(flow(new JLabel("Evidence"), evidenceBox), BorderLayout.SOUTH);
        JSplitPane resultSplit = new JSplitPane(JSplitPane.VERTICAL_SPLIT, new JScrollPane(resultTable), detail);
        resultSplit.setResizeWeight(0.45);
        JPanel resultsTab = new JPanel(new BorderLayout(0, 6));
        resultsTab.add(resultsInfo, BorderLayout.NORTH);
        resultsTab.add(resultSplit, BorderLayout.CENTER);
        resultsTab.add(flow(record), BorderLayout.SOUTH);

        JTabbedPane tabs = new JTabbedPane();
        tabs.addTab("1. Controls", controlsTab);
        tabs.addTab("2. Probes", probesTab);
        tabs.addTab("3. Results", resultsTab);

        JTextArea activity = new JTextArea(6, 60);
        activity.setEditable(false);
        activity.setLineWrap(true);
        activity.setWrapStyleWord(true);
        JLabel status = new JLabel(" ");
        status.setForeground(Color.GRAY);
        JButton close = new JButton("Close");

        JPanel top = new JPanel(new GridBagLayout());
        GridBagConstraints g = new GridBagConstraints();
        g.gridx = 0;
        g.gridy = 0;
        g.anchor = GridBagConstraints.WEST;
        g.fill = GridBagConstraints.HORIZONTAL;
        g.weightx = 1;
        g.insets = new Insets(2, 0, 2, 0);
        top.add(new JLabel("Project - type to search"), g);
        g.gridy++;
        top.add(search, g);
        g.gridy++;
        JScrollPane projectScroll = new JScrollPane(projects);
        projectScroll.setPreferredSize(new Dimension(900, 70));
        top.add(projectScroll, g);
        g.gridy++;
        JPanel sourceRow = new JPanel(new BorderLayout(8, 0));
        sourceRow.add(new JLabel("Traffic"), BorderLayout.WEST);
        sourceRow.add(source, BorderLayout.CENTER);
        sourceRow.add(modelInfo, BorderLayout.EAST);
        top.add(sourceRow, g);
        JPanel bottom = new JPanel(new BorderLayout(0, 4));
        bottom.add(new JLabel("AI activity"), BorderLayout.NORTH);
        bottom.add(new JScrollPane(activity), BorderLayout.CENTER);
        bottom.add(status, BorderLayout.SOUTH);
        JSplitPane body = new JSplitPane(JSplitPane.VERTICAL_SPLIT, tabs, bottom);
        body.setResizeWeight(0.75);
        JPanel content = new JPanel(new BorderLayout(0, 8));
        content.setBorder(BorderFactory.createEmptyBorder(10, 12, 6, 12));
        content.add(top, BorderLayout.NORTH);
        content.add(body, BorderLayout.CENTER);
        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT));
        buttons.add(close);
        dialog.getContentPane().add(content, BorderLayout.CENTER);
        dialog.getContentPane().add(buttons, BorderLayout.SOUTH);

        // state
        boolean[] busy = {false};
        List<HttpRequestResponse> traffic = new ArrayList<>();
        int[] probeRow = {-1};
        Log log = (kind, text) -> SwingUtilities.invokeLater(() -> {
            if (text == null || text.isBlank()) return;
            String prefix = "error".equals(kind) ? "ERROR: " : "step".equals(kind) ? "> " : "";
            activity.append(prefix + text + "\n");
            activity.setCaretPosition(activity.getDocument().getLength());
        });
        Consumer<String> say = text -> SwingUtilities.invokeLater(() -> {
            status.setForeground(text.startsWith("Could not") || text.startsWith("Error") ? RED : Color.GRAY);
            status.setText(text);
        });
        Runnable updateButtons = () -> {
            ProjectItem p = projects.getSelectedValue();
            boolean project = p != null;
            run.setEnabled(!busy[0] && project && controls.rows.stream().anyMatch(c -> c.run));
            boolean approved = probes.rows.stream().anyMatch(pr -> pr.approved && pr.sent == null);
            sendProbes.setEnabled(!busy[0] && project && approved);
            approveSafe.setEnabled(!busy[0] && !probes.rows.isEmpty());
            probeRepeater.setEnabled(probeTable.getSelectedRow() >= 0);
            record.setEnabled(!busy[0] && project && results.rows.stream().anyMatch(r -> r.record && !NO_RECORD.equals(r.recordAs)));
            tickPassive.setEnabled(!busy[0]);
            tickActive.setEnabled(!busy[0]);
            tickNone.setEnabled(!busy[0]);
            search.setEnabled(!busy[0]);
            projects.setEnabled(!busy[0]);
            source.setEnabled(!busy[0]);
        };
        controls.addTableModelListener(e -> updateButtons.run());
        probes.addTableModelListener(e -> updateButtons.run());
        results.addTableModelListener(e -> updateButtons.run());
        Consumer<Boolean> setBusy = b -> SwingUtilities.invokeLater(() -> {
            busy[0] = b;
            updateButtons.run();
        });

        // project list
        Runnable filterProjects = () -> {
            ProjectItem current = projects.getSelectedValue();
            String q = search.getText().trim().toLowerCase(Locale.ROOT);
            projectModel.clear();
            for (ProjectItem it : allProjects) {
                if (q.isEmpty() || it.label.toLowerCase(Locale.ROOT).contains(q)) projectModel.addElement(it);
            }
            if (current != null && projectModel.contains(current)) projects.setSelectedValue(current, true);
            else if (projectModel.size() > 0 && !q.isEmpty()) projects.setSelectedIndex(0);
        };
        search.getDocument().addDocumentListener(new DocumentListener() {
            @Override
            public void insertUpdate(DocumentEvent e) {
                filterProjects.run();
            }

            @Override
            public void removeUpdate(DocumentEvent e) {
                filterProjects.run();
            }

            @Override
            public void changedUpdate(DocumentEvent e) {
                filterProjects.run();
            }
        });

        String[] loadedFor = {null};
        Runnable loadControls = () -> {
            ProjectItem p = projects.getSelectedValue();
            updateButtons.run();
            if (p == null || p.id.equals(loadedFor[0])) return;
            loadedFor[0] = p.id;
            rememberProject.accept(p.id);
            controls.rows.clear();
            controls.fireTableDataChanged();
            probes.rows.clear();
            probes.fireTableDataChanged();
            results.rows.clear();
            results.fireTableDataChanged();
            controlsInfo.setText("Loading the project's checklists...");
            pool.submit(() -> {
                try {
                    Map<String, Object> data = client.get().checklist(p.id);
                    List<Control> rows = new ArrayList<>();
                    for (Object o : Json.list(data.get("controls"))) {
                        Map<String, Object> m = Json.obj(o);
                        Control c = new Control();
                        c.checklistId = Json.str(m.get("checklist_id"));
                        c.checklist = Json.str(m.get("checklist"));
                        c.id = Json.str(m.get("control_id"));
                        c.title = Json.str(m.get("title"));
                        c.section = Json.str(m.get("section"));
                        c.mode = Json.str(m.get("mode"));
                        c.safety = Json.str(m.get("safety"));
                        c.status = Json.str(m.get("status"));
                        c.run = "passive".equals(c.mode) && "not_tested".equals(c.status);
                        rows.add(c);
                    }
                    Object m = data.get("manual");
                    int manual = m instanceof Number ? ((Number) m).intValue() : 0;
                    SwingUtilities.invokeLater(() -> {
                        if (!p.id.equals(loadedFor[0])) return;
                        controls.rows.addAll(rows);
                        controls.fireTableDataChanged();
                        long passive = rows.stream().filter(c -> "passive".equals(c.mode)).count();
                        controlsInfo.setText(rows.isEmpty()
                                ? "This project has no checklist yet: pick one on its Checklist tab in PenRep."
                                : passive + " passive, " + (rows.size() - passive) + " active. " + manual + " manual control(s) are checked in PenRep.");
                        updateButtons.run();
                    });
                } catch (PenRepClient.PenRepException ex) {
                    SwingUtilities.invokeLater(() -> controlsInfo.setText("Could not load checklists: " + ex.getMessage()));
                }
            });
        };
        projects.addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) loadControls.run();
        });
        tickPassive.addActionListener(e -> {
            for (Control c : controls.rows) c.run = "passive".equals(c.mode) && "not_tested".equals(c.status);
            controls.fireTableDataChanged();
        });
        tickActive.addActionListener(e -> {
            for (Control c : controls.rows) c.run = c.run || ("active".equals(c.mode) && "not_tested".equals(c.status));
            controls.fireTableDataChanged();
        });
        tickNone.addActionListener(e -> {
            for (Control c : controls.rows) c.run = false;
            controls.fireTableDataChanged();
        });

        // results helpers
        Consumer<List<Verdict>> addVerdicts = list -> SwingUtilities.invokeLater(() -> {
            for (Verdict v : list) {
                results.rows.removeIf(r -> r.controlId.equals(v.controlId) && r.checklistId.equals(v.checklistId));
                results.rows.add(v);
            }
            results.fireTableDataChanged();
        });
        Runnable showEvidence = () -> {
            int sel = resultTable.getSelectedRow();
            Verdict v = sel >= 0 ? results.rows.get(sel) : null;
            int i = evidenceBox.getSelectedIndex();
            HttpRequestResponse rr = v != null && i >= 0 && i < v.evidence.size() ? v.evidence.get(i) : null;
            evReq.setRequest(rr != null ? rr.request() : HttpRequest.httpRequest());
            evResp.setResponse(rr != null && rr.response() != null ? rr.response() : HttpResponse.httpResponse());
        };
        resultTable.getSelectionModel().addListSelectionListener(e -> {
            if (e.getValueIsAdjusting()) return;
            int sel = resultTable.getSelectedRow();
            Verdict v = sel >= 0 ? results.rows.get(sel) : null;
            reasoning.setText(v == null ? "" : v.controlId + " " + v.title + ": " + v.verdict.toUpperCase(Locale.ROOT) + "\n" + v.reasoning);
            reasoning.setCaretPosition(0);
            evidenceBox.removeAllItems();
            if (v != null) {
                for (int i = 0; i < v.evidence.size(); i++) {
                    HttpRequest r = v.evidence.get(i).request();
                    evidenceBox.addItem((i + 1) + ": " + r.method() + " " + r.url());
                }
            }
            showEvidence.run();
            updateButtons.run();
        });
        evidenceBox.addActionListener(e -> showEvidence.run());

        // probes helpers
        Runnable commitEdit = () -> {
            int prev = probeRow[0];
            if (prev >= 0 && prev < probes.rows.size() && probeReq.isModified()) {
                Probe p = probes.rows.get(prev);
                p.edited = probeReq.getRequest().toByteArray().getBytes();
                if (p.sent != null) {
                    p.sent = null;
                    p.result = "edited";
                }
            }
        };
        probeTable.getSelectionModel().addListSelectionListener(e -> {
            if (e.getValueIsAdjusting()) return;
            commitEdit.run();
            int sel = probeTable.getSelectedRow();
            probeRow[0] = sel;
            Probe p = sel >= 0 ? probes.rows.get(sel) : null;
            probeReq.setRequest(p != null ? HttpRequest.httpRequest(p.service, ByteArray.byteArray(p.raw())) : HttpRequest.httpRequest());
            probeResp.setResponse(p != null && p.sent != null && p.sent.response() != null ? p.sent.response() : HttpResponse.httpResponse());
            updateButtons.run();
        });
        approveSafe.addActionListener(e -> {
            for (Probe p : probes.rows) p.approved = p.approved || !"intrusive".equals(p.safety);
            probes.fireTableDataChanged();
        });
        probeRepeater.addActionListener(e -> {
            commitEdit.run();
            int sel = probeTable.getSelectedRow();
            if (sel < 0) return;
            Probe p = probes.rows.get(sel);
            api.repeater().sendToRepeater(HttpRequest.httpRequest(p.service, ByteArray.byteArray(p.raw())), "Checklist " + p.controlId);
            say.accept("Sent the " + p.controlId + " probe to Repeater.");
        });

        // run
        run.addActionListener(e -> {
            ProjectItem p = projects.getSelectedValue();
            if (p == null || busy[0]) return;
            List<Control> chosen = new ArrayList<>();
            for (Control c : controls.rows) if (c.run) chosen.add(c);
            boolean fromSelection = !picked.isEmpty() && source.getSelectedIndex() == 0;
            setBusy.accept(true);
            activity.setText("");
            say.accept("Collecting traffic...");
            pool.submit(() -> {
                try {
                    List<HttpRequestResponse> t = fromSelection ? selectedTraffic(picked) : proxyTraffic(log);
                    if (t.isEmpty()) {
                        say.accept("Could not run: no traffic. Browse the application through Burp first, or select requests.");
                        return;
                    }
                    log.line("step", "Sending " + t.size() + " request(s) and " + chosen.size() + " control(s) to PenRep");
                    say.accept("PenRep's AI is checking the controls...");
                    List<Map<String, Object>> items = new ArrayList<>();
                    for (HttpRequestResponse rr : t) items.add(item(rr, MAX_MESSAGE));
                    List<Map<String, Object>> refs = new ArrayList<>();
                    for (Control c : chosen) refs.add(Map.of("checklist_id", c.checklistId, "control_id", c.id));
                    Map<String, Object> req = new LinkedHashMap<>();
                    req.put("project_id", p.id);
                    if (!model.get().isEmpty()) req.put("model", model.get());
                    req.put("controls", refs);
                    req.put("items", items);
                    Map<String, Object> res = runJob(client.get(), "run", req, log);
                    List<Verdict> verdicts = new ArrayList<>();
                    for (Object o : Json.list(res.get("verdicts"))) verdicts.add(verdict(Json.obj(o), t));
                    Map<String, String> statusOf = new LinkedHashMap<>();
                    for (Control c : chosen) statusOf.put(c.checklistId + "/" + c.id, c.status);
                    for (Object o : Json.list(res.get("skipped"))) {
                        Map<String, Object> s = Json.obj(o);
                        Verdict v = new Verdict();
                        v.checklistId = Json.str(s.get("checklist_id"));
                        v.controlId = Json.str(s.get("control_id"));
                        v.title = Json.str(s.get("title"));
                        v.reasoning = "No probe proposed: " + Json.str(s.get("reason"));
                        v.status = statusOf.getOrDefault(v.checklistId + "/" + v.controlId, "not_tested");
                        verdicts.add(v);
                    }
                    List<Probe> newProbes = new ArrayList<>();
                    for (Object o : Json.list(res.get("probes"))) {
                        Map<String, Object> m = Json.obj(o);
                        Probe pr = new Probe();
                        pr.checklistId = Json.str(m.get("checklist_id"));
                        pr.controlId = Json.str(m.get("control_id"));
                        pr.title = Json.str(m.get("title"));
                        pr.safety = Json.str(m.get("safety"));
                        pr.purpose = Json.str(m.get("purpose"));
                        pr.request = Json.str(m.get("request"));
                        int n = m.get("exchange") instanceof Number ? ((Number) m.get("exchange")).intValue() : 1;
                        HttpRequestResponse base = t.get(Math.max(1, Math.min(n, t.size())) - 1);
                        pr.service = base.request().httpService();
                        pr.url = base.request().url();
                        newProbes.add(pr);
                    }
                    addVerdicts.accept(verdicts);
                    SwingUtilities.invokeLater(() -> {
                        traffic.clear();
                        traffic.addAll(t);
                        probeRow[0] = -1;
                        probes.rows.clear();
                        probes.rows.addAll(newProbes);
                        probes.fireTableDataChanged();
                        probesInfo.setText(newProbes.isEmpty() ? "No probes for this run."
                                : newProbes.size() + " probe(s). Tick Send for each one you approve (edit the request if needed), then click Send approved and evaluate.");
                        tabs.setSelectedIndex(newProbes.isEmpty() ? 2 : 1);
                    });
                    long fails = verdicts.stream().filter(v -> "fail".equals(v.verdict)).count();
                    say.accept(verdicts.size() + " verdict(s) (" + fails + " fail), " + newProbes.size() + " probe(s) to review. Nothing is recorded until you click Record.");
                } catch (PenRepClient.PenRepException ex) {
                    log.line("error", ex.getMessage());
                    say.accept("Could not run the checklist: " + ex.getMessage());
                } catch (InterruptedException ex) {
                    Thread.currentThread().interrupt();
                } catch (RuntimeException ex) {
                    api.logging().logToError(ex);
                    say.accept("Error: " + ex);
                } finally {
                    setBusy.accept(false);
                }
            });
        });

        // send probes, then evaluate
        sendProbes.addActionListener(e -> {
            ProjectItem p = projects.getSelectedValue();
            if (p == null || busy[0]) return;
            commitEdit.run();
            probeRow[0] = -1;
            probeTable.clearSelection();
            List<Probe> todo = new ArrayList<>();
            for (Probe pr : probes.rows) if (pr.approved && pr.sent == null) todo.add(pr);
            if (todo.isEmpty()) return;
            setBusy.accept(true);
            say.accept("Sending " + todo.size() + " approved probe(s)...");
            pool.submit(() -> {
                try {
                    Set<String> touched = new HashSet<>();
                    for (Probe pr : todo) {
                        HttpRequest req = HttpRequest.httpRequest(pr.service, ByteArray.byteArray(pr.raw()));
                        log.line("step", "Sending " + pr.controlId + " probe: " + req.method() + " " + req.url());
                        try {
                            HttpRequestResponse rr = api.http().sendRequest(req);
                            pr.sent = rr;
                            pr.result = rr.response() == null ? "no response" : rr.response().statusCode() + " (" + rr.response().toByteArray().length() + " bytes)";
                            touched.add(pr.checklistId + "/" + pr.controlId);
                        } catch (RuntimeException ex) {
                            pr.result = "error: " + ex.getMessage();
                        }
                        SwingUtilities.invokeLater(probes::fireTableDataChanged);
                    }
                    List<Probe> sent = new ArrayList<>();
                    for (Probe pr : probes.rows) {
                        if (pr.sent != null && pr.sent.response() != null && touched.contains(pr.checklistId + "/" + pr.controlId)) sent.add(pr);
                    }
                    if (sent.isEmpty()) {
                        say.accept("Could not evaluate: no probe got a response.");
                        return;
                    }
                    say.accept("PenRep's AI is judging the responses...");
                    List<Map<String, Object>> items = new ArrayList<>();
                    List<HttpRequestResponse> numbered = new ArrayList<>();
                    for (Probe pr : sent) {
                        Map<String, Object> it = item(pr.sent, MAX_MESSAGE);
                        it.put("checklist_id", pr.checklistId);
                        it.put("control_id", pr.controlId);
                        it.put("purpose", pr.purpose);
                        items.add(it);
                        numbered.add(pr.sent);
                    }
                    Map<String, Object> req = new LinkedHashMap<>();
                    req.put("project_id", p.id);
                    if (!model.get().isEmpty()) req.put("model", model.get());
                    req.put("probes", items);
                    Map<String, Object> res = runJob(client.get(), "evaluate", req, log);
                    List<Verdict> verdicts = new ArrayList<>();
                    for (Object o : Json.list(res.get("verdicts"))) {
                        Verdict v = verdict(Json.obj(o), numbered);
                        if (v.evidence.isEmpty() && "fail".equals(v.verdict)) {
                            for (Probe pr : sent) {
                                if (pr.controlId.equals(v.controlId) && v.evidence.size() < MAX_EVIDENCE) v.evidence.add(pr.sent);
                            }
                        }
                        verdicts.add(v);
                    }
                    addVerdicts.accept(verdicts);
                    SwingUtilities.invokeLater(() -> tabs.setSelectedIndex(2));
                    long fails = verdicts.stream().filter(v -> "fail".equals(v.verdict)).count();
                    say.accept(verdicts.size() + " active control verdict(s) (" + fails + " fail). Review them on the Results tab.");
                } catch (PenRepClient.PenRepException ex) {
                    log.line("error", ex.getMessage());
                    say.accept("Could not evaluate: " + ex.getMessage());
                } catch (InterruptedException ex) {
                    Thread.currentThread().interrupt();
                } catch (RuntimeException ex) {
                    api.logging().logToError(ex);
                    say.accept("Error: " + ex);
                } finally {
                    setBusy.accept(false);
                }
            });
        });

        // record
        record.addActionListener(e -> {
            ProjectItem p = projects.getSelectedValue();
            if (p == null || busy[0]) return;
            if (resultTable.isEditing()) resultTable.getCellEditor().stopCellEditing();
            List<Verdict> chosen = new ArrayList<>();
            for (Verdict v : results.rows) if (v.record && !NO_RECORD.equals(v.recordAs)) chosen.add(v);
            if (chosen.isEmpty()) return;
            setBusy.accept(true);
            say.accept("Recording " + chosen.size() + " result(s) in PenRep...");
            pool.submit(() -> {
                try {
                    List<Map<String, Object>> list = new ArrayList<>();
                    for (Verdict v : chosen) {
                        Map<String, Object> m = new LinkedHashMap<>();
                        m.put("checklist_id", v.checklistId);
                        m.put("control_id", v.controlId);
                        m.put("status", v.recordAs);
                        m.put("note", v.reasoning.length() > 2900 ? v.reasoning.substring(0, 2900) : v.reasoning);
                        if ("fail".equals(v.recordAs)) {
                            if (v.templateId != null) m.put("template_id", v.templateId);
                            m.put("vulnerability", v.vulnerability);
                            m.put("caption", v.caption);
                            m.put("highlight_request", v.hlRequest);
                            m.put("highlight_response", v.hlResponse);
                            List<Map<String, Object>> ev = new ArrayList<>();
                            for (HttpRequestResponse rr : v.evidence) ev.add(item(rr, Integer.MAX_VALUE));
                            m.put("items", ev);
                        }
                        list.add(m);
                    }
                    Map<String, Object> req = new LinkedHashMap<>();
                    req.put("project_id", p.id);
                    if (!model.get().isEmpty()) req.put("model", model.get());
                    req.put("results", list);
                    Map<String, Object> res = runJob(client.get(), "apply", req, log);
                    Map<String, Map<String, Object>> done = new LinkedHashMap<>();
                    for (Object o : Json.list(res.get("results"))) {
                        Map<String, Object> r = Json.obj(o);
                        done.put(Json.str(r.get("control_id")), r);
                    }
                    SwingUtilities.invokeLater(() -> {
                        for (Verdict v : chosen) {
                            Map<String, Object> r = done.get(v.controlId);
                            if (r == null) {
                                v.outcome = "error (see activity)";
                                continue;
                            }
                            String action = Json.str(r.get("action"));
                            v.status = Json.str(r.get("status"));
                            v.outcome = "created".equals(action) ? "Created " + Json.str(r.get("ref"))
                                    : "merged".equals(action) ? "Added to " + Json.str(r.get("ref")) : "Recorded";
                            v.record = false;
                        }
                        for (Control c : controls.rows) {
                            Map<String, Object> r = done.get(c.id);
                            if (r != null) {
                                c.status = Json.str(r.get("status"));
                                c.run = false;
                            }
                        }
                        results.fireTableDataChanged();
                        controls.fireTableDataChanged();
                    });
                    int errors = Json.list(res.get("errors")).size();
                    say.accept(done.size() + " result(s) recorded in PenRep" + (errors > 0 ? ", " + errors + " failed (see activity)." : "."));
                } catch (PenRepClient.PenRepException ex) {
                    log.line("error", ex.getMessage());
                    say.accept("Could not record: " + ex.getMessage());
                } catch (InterruptedException ex) {
                    Thread.currentThread().interrupt();
                } catch (RuntimeException ex) {
                    api.logging().logToError(ex);
                    say.accept("Error: " + ex);
                } finally {
                    setBusy.accept(false);
                }
            });
        });

        close.addActionListener(e -> dialog.dispose());
        dialog.getRootPane().registerKeyboardAction(e -> dialog.dispose(), KeyStroke.getKeyStroke(java.awt.event.KeyEvent.VK_ESCAPE, 0),
                JComponent.WHEN_IN_FOCUSED_WINDOW);

        pool.submit(() -> {
            try {
                List<ProjectItem> items = new ArrayList<>();
                for (Object o : Json.list(client.get().projects().get("projects"))) {
                    Map<String, Object> m = Json.obj(o);
                    String code = Json.str(m.get("code"));
                    items.add(new ProjectItem(Json.str(m.get("id")), (code.isEmpty() ? "" : "[" + code + "] ") + Json.str(m.get("name"))));
                }
                SwingUtilities.invokeLater(() -> {
                    allProjects.addAll(items);
                    filterProjects.run();
                    String want = lastProject.get();
                    for (ProjectItem it : items) {
                        if (it.id.equals(want)) projects.setSelectedValue(it, true);
                    }
                    if (items.isEmpty()) say.accept("No projects where you can test.");
                    updateButtons.run();
                });
            } catch (PenRepClient.PenRepException ex) {
                say.accept("Could not load projects: " + ex.getMessage());
            }
        });

        updateButtons.run();
        api.userInterface().applyThemeToComponent(dialog);
        dialog.pack();
        dialog.setSize(Math.max(dialog.getWidth(), 1000), Math.max(dialog.getHeight(), 820));
        dialog.setLocationRelativeTo(owner);
        dialog.setVisible(true);
    }
}
