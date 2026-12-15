package com.penrep;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.core.Marker;
import burp.api.montoya.core.Range;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.persistence.Preferences;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.ui.contextmenu.AuditIssueContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import burp.api.montoya.ui.contextmenu.MessageEditorHttpRequestResponse;

import javax.swing.*;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.table.AbstractTableModel;
import java.awt.*;
import java.awt.event.ActionEvent;
import java.awt.event.InputEvent;
import java.awt.event.KeyAdapter;
import java.awt.event.KeyEvent;
import java.net.URI;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/** "Send to PenRep": right-click a request or scanner issue, pick a project, and PenRep's AI writes the finding. */
public class PenRepExtension implements BurpExtension {
    private static final String NAME = "PenRep";
    private static final String KEY_URL = "penrep.url";
    private static final String KEY_TOKEN = "penrep.token";
    private static final String KEY_PROJECT = "penrep.lastProject";
    private static final String KEY_MODEL = "penrep.model";
    private static final String KEY_HL_PROJECT = "penrep.highlightProject";
    private static final String KEY_HL_ON = "penrep.highlight";
    private static final int MAX_ITEMS = 5;
    private static final long JOB_TIMEOUT_MS = 6 * 60 * 1000;

    private MontoyaApi api;
    private Preferences prefs;
    private LoginFlows flows;
    private ProxyHighlighter highlighter;
    private ChecklistRunner runner;
    private volatile Runnable hlLoader;
    private static final String NO_ROLE = "(none - use the newest session from Proxy history)";
    private final ExecutorService pool = Executors.newFixedThreadPool(3, r -> {
        Thread t = new Thread(r, "penrep-sender");
        t.setDaemon(true);
        return t;
    });

    /** One thing to send: either a list of request/responses, or a scanner issue with its evidence. */
    private static final class Payload {
        final List<HttpRequestResponse> items = new ArrayList<>();
        AuditIssue issue;
        Range selection;
        MessageEditorHttpRequestResponse.SelectionContext selectionContext;
    }

    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        this.prefs = api.persistence().preferences();
        this.flows = new LoginFlows(api, pool, this::client, () -> pref(KEY_MODEL));
        this.highlighter = new ProxyHighlighter(api, pool, this::client, () -> pref(KEY_HL_PROJECT),
                () -> "1".equals(pref(KEY_HL_ON)) && !pref(KEY_URL).isEmpty() && !pref(KEY_TOKEN).isEmpty());
        api.proxy().registerResponseHandler(highlighter);
        this.runner = new ChecklistRunner(api, pool, this::client, () -> pref(KEY_PROJECT), pid -> prefs.setString(KEY_PROJECT, pid),
                () -> pref(KEY_MODEL));
        api.extension().setName(NAME);
        // Swing components must be created on the event dispatch thread or Burp's look and feel may not paint them.
        JComponent[] tab = new JComponent[1];
        try {
            if (SwingUtilities.isEventDispatchThread()) {
                tab[0] = settingsPanel();
            } else {
                SwingUtilities.invokeAndWait(() -> tab[0] = settingsPanel());
            }
        } catch (Exception e) {
            throw new IllegalStateException("Could not build the PenRep tab", e);
        }
        api.userInterface().registerSuiteTab(NAME, tab[0]);
        api.userInterface().registerContextMenuItemsProvider(new ContextMenuItemsProvider() {
            @Override
            public List<Component> provideMenuItems(ContextMenuEvent event) {
                return menu(collect(List.of(), event.selectedRequestResponses(), event.messageEditorRequestResponse().orElse(null)),
                        event.selectedRequestResponses());
            }

            @Override
            public List<Component> provideMenuItems(AuditIssueContextMenuEvent event) {
                return menu(collect(event.selectedIssues(), List.of(), null), List.of());
            }
        });
        api.extension().registerUnloadingHandler(pool::shutdownNow);
        api.logging().logToOutput("PenRep extension loaded. Configure it in the PenRep tab, then right-click > Send to PenRep.");
    }

    private String pref(String key) {
        String v = prefs.getString(key);
        return v == null ? "" : v;
    }

    private PenRepClient client() {
        return new PenRepClient(pref(KEY_URL), pref(KEY_TOKEN));
    }

    // ---------- context menu ----------
    private List<Payload> collect(List<AuditIssue> issues, List<HttpRequestResponse> selected, MessageEditorHttpRequestResponse editor) {
        List<Payload> out = new ArrayList<>();
        if (issues != null && !issues.isEmpty()) {
            for (AuditIssue issue : issues) {
                Payload p = new Payload();
                p.issue = issue;
                for (HttpRequestResponse rr : issue.requestResponses()) {
                    if (p.items.size() < MAX_ITEMS) p.items.add(rr);
                }
                out.add(p);
            }
            return out;
        }
        Payload p = new Payload();
        if (selected != null && !selected.isEmpty()) {
            for (HttpRequestResponse rr : selected) {
                if (p.items.size() < MAX_ITEMS && rr.request() != null) p.items.add(rr);
            }
        } else if (editor != null && editor.requestResponse() != null) {
            p.items.add(editor.requestResponse());
            p.selection = editor.selectionOffsets().orElse(null);
            p.selectionContext = editor.selectionContext();
        }
        if (!p.items.isEmpty()) out.add(p);
        return out;
    }

    private List<Component> menu(List<Payload> payloads, List<HttpRequestResponse> selected) {
        if (payloads.isEmpty()) return List.of();
        int issues = (int) payloads.stream().filter(p -> p.issue != null).count();
        String label = "Send to PenRep";
        if (issues > 1) label += " (" + issues + " issues)";
        else if (issues == 0 && payloads.get(0).items.size() > 1) label += " (" + payloads.get(0).items.size() + " requests)";
        JMenuItem item = new JMenuItem(label);
        item.addActionListener(e -> showDialog(payloads));
        if (issues > 0) return List.of(item);
        List<HttpRequestResponse> steps = selected != null && !selected.isEmpty() ? selected : payloads.get(0).items;
        JMenuItem flow = new JMenuItem("Save as PenRep login flow" + (steps.size() > 1 ? " (" + Math.min(steps.size(), LoginFlows.MAX_STEPS) + " requests)" : ""));
        flow.addActionListener(e -> {
            if (pref(KEY_URL).isEmpty() || pref(KEY_TOKEN).isEmpty()) {
                JOptionPane.showMessageDialog(api.userInterface().swingUtils().suiteFrame(),
                        "Set the PenRep URL and API token in the PenRep tab first.", NAME, JOptionPane.WARNING_MESSAGE);
                return;
            }
            flows.showRecordDialog(steps, pref(KEY_PROJECT), pid -> prefs.setString(KEY_PROJECT, pid));
        });
        JMenuItem checklist = new JMenuItem("Run PenRep checklist on " + (steps.size() > 1 ? steps.size() + " requests" : "this request"));
        checklist.setToolTipText("The AI checks the project's checklist controls against these requests; active checks need your approval");
        checklist.addActionListener(e -> {
            if (pref(KEY_URL).isEmpty() || pref(KEY_TOKEN).isEmpty()) {
                JOptionPane.showMessageDialog(api.userInterface().swingUtils().suiteFrame(),
                        "Set the PenRep URL and API token in the PenRep tab first.", NAME, JOptionPane.WARNING_MESSAGE);
                return;
            }
            runner.show(steps);
        });
        return List.of(item, flow, checklist);
    }

    // ---------- send dialog ----------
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

    private static final class FindingRow {
        String id;
        String ref;
        String title;
        String severity;
        String status;
        boolean open;
        int saved;
    }

    /** Findings of the selected project; the Retest column is the only editable one. */
    private static final class FindingsModel extends AbstractTableModel {
        private static final long serialVersionUID = 1L;
        private static final String[] COLUMNS = {"Retest", "Ref", "Title", "Severity", "Status", "Saved req."};
        final List<FindingRow> all = new ArrayList<>();
        final List<FindingRow> rows = new ArrayList<>();
        final Set<String> checked = new LinkedHashSet<>();
        boolean showAll;
        Runnable onChange = () -> { };

        void setAll(List<FindingRow> items) {
            all.clear();
            all.addAll(items);
            checked.clear();
            refilter();
        }

        void refilter() {
            rows.clear();
            for (FindingRow r : all) {
                if (showAll || r.open || checked.contains(r.id)) rows.add(r);
            }
            fireTableDataChanged();
            onChange.run();
        }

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
            return c == 0 ? Boolean.class : c == 5 ? Integer.class : String.class;
        }

        @Override
        public boolean isCellEditable(int r, int c) {
            return c == 0;
        }

        @Override
        public Object getValueAt(int r, int c) {
            FindingRow f = rows.get(r);
            switch (c) {
                case 0: return checked.contains(f.id);
                case 1: return f.ref;
                case 2: return f.title;
                case 3: return f.severity;
                case 4: return f.status.replace('_', ' ');
                default: return f.saved;
            }
        }

        @Override
        public void setValueAt(Object value, int r, int c) {
            if (c != 0) return;
            String id = rows.get(r).id;
            if (Boolean.TRUE.equals(value)) checked.add(id);
            else checked.remove(id);
            fireTableCellUpdated(r, c);
            onChange.run();
        }
    }

    private static GridBagConstraints row(int y, int top, boolean grow) {
        GridBagConstraints c = new GridBagConstraints();
        c.gridx = 0;
        c.gridy = y;
        c.weightx = 1;
        c.weighty = grow ? 1 : 0;
        c.fill = grow ? GridBagConstraints.BOTH : GridBagConstraints.HORIZONTAL;
        c.insets = new Insets(top, 0, 0, 0);
        return c;
    }

    private void showDialog(List<Payload> payloads) {
        Frame owner = api.userInterface().swingUtils().suiteFrame();
        if (pref(KEY_URL).isEmpty() || pref(KEY_TOKEN).isEmpty()) {
            JOptionPane.showMessageDialog(owner, "Set the PenRep URL and API token in the PenRep tab first.", NAME, JOptionPane.WARNING_MESSAGE);
            return;
        }
        JDialog dialog = new JDialog(owner, "Send to PenRep", false);
        List<ProjectItem> allProjects = new ArrayList<>();
        DefaultListModel<ProjectItem> projectModel = new DefaultListModel<>();
        JList<ProjectItem> projects = new JList<>(projectModel);
        projects.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        projects.setVisibleRowCount(5);
        JTextField search = new JTextField();
        search.setToolTipText("Type to filter projects by name or code");

        FindingsModel model = new FindingsModel();
        JTable table = new JTable(model);
        table.setAutoCreateRowSorter(true);
        table.setFillsViewportHeight(true);
        table.setPreferredScrollableViewportSize(new Dimension(640, 170));
        int[] widths = {55, 80, 330, 70, 110, 70};
        for (int i = 0; i < widths.length; i++) table.getColumnModel().getColumn(i).setPreferredWidth(widths[i]);
        JCheckBox showAll = new JCheckBox("Show all findings (including closed)");
        JButton repeater = new JButton("Open in Repeater");
        repeater.setEnabled(false);
        repeater.setToolTipText("Logs in again with the session role, then loads the request saved with the selected finding into Repeater");
        JButton replay = new JButton("Replay & retest");
        replay.setEnabled(false);
        replay.setToolTipText("For each ticked finding: log in with the session role, replay its saved request(s) and send the result to PenRep as a retest");
        JButton retestAll = new JButton("Retest all");
        retestAll.setEnabled(false);
        retestAll.setToolTipText("Replay & retest every open finding that has a saved request");
        JComboBox<String> roleBox = new JComboBox<>(new String[]{NO_ROLE});
        roleBox.setToolTipText("Login flow used for a fresh session (record one with right-click > Save as PenRep login flow)");
        JLabel roleInfo = new JLabel(" ");
        roleInfo.setForeground(Color.GRAY);
        JLabel findingsInfo = new JLabel(" ");
        findingsInfo.setForeground(Color.GRAY);

        JTextArea prompt = new JTextArea(3, 44);
        prompt.setLineWrap(true);
        prompt.setWrapStyleWord(true);
        JButton send = new JButton("Send");
        send.setEnabled(false);
        JButton cancel = new JButton("Close");
        JButton openWeb = new JButton("Open in PenRep");
        openWeb.setVisible(false);
        String[] openUrl = {null};
        JLabel status = new JLabel(" ");
        status.setForeground(Color.GRAY);
        JTextArea activity = new JTextArea(9, 44);
        activity.setEditable(false);
        activity.setLineWrap(true);
        activity.setWrapStyleWord(true);
        activity.setText("The AI's analysis and decisions appear here after you click Send.");
        activity.setForeground(Color.GRAY);
        JScrollPane activityScroll = new JScrollPane(activity);
        String modelPref = pref(KEY_MODEL);
        JLabel modelInfo = new JLabel("AI model: " + (modelPref.isEmpty() ? "server default" : modelPref) + " (change it in the PenRep tab)");
        modelInfo.setForeground(Color.GRAY);
        boolean[] busy = {false};

        JPanel findingsHeader = new JPanel(new BorderLayout());
        findingsHeader.setOpaque(false);
        findingsHeader.add(new JLabel("Findings - tick Retest to retest them with this request"), BorderLayout.WEST);
        findingsHeader.add(showAll, BorderLayout.EAST);
        JPanel findingsFooter = new JPanel(new BorderLayout());
        findingsFooter.setOpaque(false);
        findingsFooter.add(findingsInfo, BorderLayout.WEST);
        JPanel findingButtons = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
        findingButtons.setOpaque(false);
        findingButtons.add(repeater);
        findingButtons.add(replay);
        findingButtons.add(retestAll);
        findingsFooter.add(findingButtons, BorderLayout.EAST);
        JPanel roleRow = new JPanel(new BorderLayout(8, 0));
        roleRow.setOpaque(false);
        roleRow.add(new JLabel("Session role"), BorderLayout.WEST);
        roleRow.add(roleBox, BorderLayout.CENTER);
        roleRow.add(roleInfo, BorderLayout.EAST);

        JPanel form = new JPanel(new GridBagLayout());
        form.setBorder(BorderFactory.createEmptyBorder(12, 12, 6, 12));
        int y = 0;
        form.add(new JLabel("Project - type to search"), row(y++, 0, false));
        form.add(search, row(y++, 4, false));
        JScrollPane projectScroll = new JScrollPane(projects);
        projectScroll.setPreferredSize(new Dimension(640, 100));
        form.add(projectScroll, row(y++, 4, false));
        form.add(findingsHeader, row(y++, 12, false));
        form.add(new JScrollPane(table), row(y++, 4, true));
        form.add(findingsFooter, row(y++, 4, false));
        form.add(roleRow, row(y++, 8, false));
        form.add(new JLabel("Prompt (optional) - e.g. \"logged in as user A, I can read user B's cards\""), row(y++, 12, false));
        form.add(new JScrollPane(prompt), row(y++, 4, false));
        JPanel activityHeader = new JPanel(new BorderLayout());
        activityHeader.setOpaque(false);
        activityHeader.add(new JLabel("AI activity"), BorderLayout.WEST);
        activityHeader.add(modelInfo, BorderLayout.EAST);
        form.add(activityHeader, row(y++, 12, false));
        form.add(activityScroll, row(y++, 4, true));
        form.add(status, row(y, 6, false));
        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT));
        buttons.add(openWeb);
        buttons.add(cancel);
        buttons.add(send);
        dialog.getContentPane().add(form, BorderLayout.CENTER);
        dialog.getContentPane().add(buttons, BorderLayout.SOUTH);

        Runnable updateButtons = () -> {
            ProjectItem selected = projects.getSelectedValue();
            int n = model.checked.size();
            send.setEnabled(!busy[0] && selected != null && selected.id != null);
            send.setText(n == 0 ? "Send" : "Send as retest (" + n + ")");
            int[] sel = table.getSelectedRows();
            boolean hasSaved = false;
            for (int r : sel) hasSaved |= model.rows.get(table.convertRowIndexToModel(r)).saved > 0;
            repeater.setEnabled(!busy[0] && hasSaved);
            boolean tickedSaved = false;
            for (FindingRow f : model.all) tickedSaved |= model.checked.contains(f.id) && f.saved > 0;
            replay.setEnabled(!busy[0] && tickedSaved && selected != null && selected.id != null);
            long replayable = model.all.stream().filter(f -> f.open && f.saved > 0).count();
            retestAll.setText(replayable > 0 ? "Retest all (" + replayable + ")" : "Retest all");
            retestAll.setEnabled(!busy[0] && replayable > 0 && selected != null && selected.id != null);
        };
        model.onChange = updateButtons;
        table.getSelectionModel().addListSelectionListener(e -> updateButtons.run());
        showAll.addActionListener(e -> {
            model.showAll = showAll.isSelected();
            model.refilter();
        });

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
        search.addKeyListener(new KeyAdapter() {
            @Override
            public void keyPressed(KeyEvent e) {
                int i = projects.getSelectedIndex();
                if (e.getKeyCode() == KeyEvent.VK_DOWN && i < projectModel.size() - 1) projects.setSelectedIndex(i + 1);
                else if (e.getKeyCode() == KeyEvent.VK_UP && i > 0) projects.setSelectedIndex(i - 1);
                else return;
                projects.ensureIndexIsVisible(projects.getSelectedIndex());
                e.consume();
            }
        });

        String[] loadedFor = {null};
        Runnable loadFindings = () -> {
            ProjectItem selected = projects.getSelectedValue();
            updateButtons.run();
            if (selected == null || selected.id == null || selected.id.equals(loadedFor[0])) return;
            loadedFor[0] = selected.id;
            model.setAll(List.of());
            findingsInfo.setText("Loading findings...");
            pool.submit(() -> {
                try {
                    List<FindingRow> rows = new ArrayList<>();
                    for (Object o : Json.list(client().findings(selected.id).get("findings"))) {
                        Map<String, Object> f = Json.obj(o);
                        FindingRow r = new FindingRow();
                        r.id = Json.str(f.get("id"));
                        r.ref = Json.str(f.get("ref"));
                        r.title = Json.str(f.get("title"));
                        r.severity = Json.str(f.get("severity"));
                        r.status = Json.str(f.get("status"));
                        r.open = Boolean.TRUE.equals(f.get("open"));
                        r.saved = f.get("saved_requests") instanceof Number ? ((Number) f.get("saved_requests")).intValue() : 0;
                        rows.add(r);
                    }
                    List<String> roles = new ArrayList<>();
                    String rolesError = null;
                    try {
                        roles = flows.roles(selected.id);
                    } catch (PenRepClient.PenRepException ex) {
                        rolesError = ex.getMessage();
                    }
                    List<String> roleNames = roles;
                    String rolesErr = rolesError;
                    SwingUtilities.invokeLater(() -> {
                        if (!selected.id.equals(loadedFor[0])) return;
                        Object keep = roleBox.getSelectedItem();
                        roleBox.removeAllItems();
                        roleBox.addItem(NO_ROLE);
                        for (String r : roleNames) roleBox.addItem(r);
                        if (keep != null && roleNames.contains(keep)) roleBox.setSelectedItem(keep);
                        else if (roleNames.size() == 1) roleBox.setSelectedIndex(1);
                        roleInfo.setText(rolesErr != null ? rolesErr : roleNames.isEmpty() ? "no login flows saved for this project" : roleNames.size() + " login flow(s)");
                    });
                    SwingUtilities.invokeLater(() -> {
                        if (!selected.id.equals(loadedFor[0])) return;
                        model.setAll(rows);
                        long open = rows.stream().filter(r -> r.open).count();
                        findingsInfo.setText(rows.isEmpty() ? "No findings yet" : open + " open of " + rows.size() + " findings");
                    });
                } catch (PenRepClient.PenRepException ex) {
                    SwingUtilities.invokeLater(() -> findingsInfo.setText("Could not load findings: " + ex.getMessage()));
                }
            });
        };
        projects.addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) loadFindings.run();
        });

        Sink sink = (kind, text) -> SwingUtilities.invokeLater(() -> {
            String line;
            switch (kind) {
                case "ai": line = "\nAI: " + text + "\n"; break;
                case "result": line = "DONE: " + text; break;
                case "error": line = "ERROR: " + text; break;
                case "info": line = "\n" + text; break;
                default: line = "  - " + text;
            }
            activity.append(line + "\n");
            activity.setCaretPosition(activity.getDocument().getLength());
        });
        Runnable startWork = () -> {
            busy[0] = true;
            updateButtons.run();
            send.setText("Working...");
            openWeb.setVisible(false);
            activity.setForeground(UIManager.getColor("TextArea.foreground"));
            activity.setText("");
            status.setForeground(Color.GRAY);
            status.setText("PenRep is analysing the traffic (usually 20-60 seconds). You can keep working in Burp.");
        };
        Finish finish = (summaries, finalUrl, allOk) -> SwingUtilities.invokeLater(() -> {
            busy[0] = false;
            highlighter.invalidate();
            model.checked.clear();
            loadedFor[0] = null;
            loadFindings.run();
            openUrl[0] = finalUrl;
            openWeb.setVisible(finalUrl != null);
            status.setForeground(allOk ? new Color(0x1E8449) : new Color(0xC0392B));
            status.setText(allOk ? "Done. Review the AI's reasoning above." : "Finished with errors, see above.");
            dialog.getRootPane().revalidate();
            if (!dialog.isDisplayable()) {
                notify(String.join("\n\n", summaries), finalUrl, allOk ? JOptionPane.INFORMATION_MESSAGE : JOptionPane.ERROR_MESSAGE);
            }
        });
        Runnable doSend = () -> {
            ProjectItem selected = projects.getSelectedValue();
            if (selected == null || selected.id == null || busy[0]) return;
            prefs.setString(KEY_PROJECT, selected.id);
            String text = prompt.getText().trim();
            List<String> retest = new ArrayList<>(model.checked);
            String role = role(roleBox);
            startWork.run();
            pool.submit(() -> {
                List<String> summaries = new ArrayList<>();
                String url = null;
                boolean ok = true;
                for (int i = 0; i < payloads.size(); i++) {
                    if (payloads.size() > 1) sink.log("info", "=== " + (i + 1) + "/" + payloads.size() + " ===");
                    Outcome o = process(payloads.get(i), selected, text, retest, role, sink);
                    summaries.add(o.summary);
                    ok &= o.ok;
                    if (url == null) url = o.url;
                }
                finish.done(summaries, url, ok);
            });
        };
        Runnable doReplay = () -> {
            ProjectItem selected = projects.getSelectedValue();
            if (selected == null || selected.id == null || busy[0]) return;
            prefs.setString(KEY_PROJECT, selected.id);
            String text = prompt.getText().trim();
            String dialogRole = role(roleBox);
            List<FindingRow> picked = new ArrayList<>();
            for (FindingRow f : model.all) {
                if (model.checked.contains(f.id)) picked.add(f);
            }
            startWork.run();
            status.setText("Logging in, replaying the saved requests and asking PenRep to judge them...");
            pool.submit(() -> {
                List<String> summaries = new ArrayList<>();
                String url = null;
                boolean ok = true;
                List<String[]> board = new ArrayList<>();
                for (FindingRow f : picked) {
                    sink.log("info", "=== " + f.ref + " " + f.title + " ===");
                    if (f.saved == 0) {
                        sink.log("error", "No saved request for this finding; send the retest traffic yourself with Retest ticked");
                        board.add(new String[]{f.ref, "no saved request", f.title});
                        ok = false;
                        continue;
                    }
                    Payload p = new Payload();
                    String usedRole = dialogRole;
                    try {
                        for (Object o : Json.list(client().savedRequests(f.id).get("requests"))) {
                            if (p.items.size() >= MAX_ITEMS) break;
                            Map<String, Object> r = Json.obj(o);
                            String reqUrl = Json.str(r.get("url"));
                            String role = Json.str(r.get("role")).isEmpty() ? dialogRole : Json.str(r.get("role"));
                            byte[] raw = Base64.getDecoder().decode(Json.str(r.get("request_b64")));
                            HttpRequestResponse rr = flows.send(reqUrl, withSession(selected.id, role, reqUrl, raw, false, dialog, sink));
                            if (LoginFlows.looksLoggedOut(rr)) {
                                sink.log("step", "The response looks logged out (" + rr.response().statusCode() + "); logging in again");
                                flows.forget(selected.id, role);
                                rr = flows.send(reqUrl, withSession(selected.id, role, reqUrl, raw, true, dialog, sink));
                            }
                            sink.log("step", "Replayed " + rr.request().method() + " " + rr.request().pathWithoutQuery() + " -> "
                                    + (rr.response() == null ? "no response" : String.valueOf(rr.response().statusCode())));
                            if (rr.response() != null) p.items.add(rr);
                            usedRole = role;
                        }
                    } catch (PenRepClient.PenRepException | RuntimeException ex) {
                        sink.log("error", f.ref + ": " + ex.getMessage());
                        board.add(new String[]{f.ref, "error", f.title});
                        ok = false;
                        continue;
                    }
                    if (p.items.isEmpty()) {
                        sink.log("error", "The target did not answer; nothing was sent to PenRep");
                        board.add(new String[]{f.ref, "no response", f.title});
                        ok = false;
                        continue;
                    }
                    String why = text.isEmpty()
                            ? "Retest: PenRep replayed the request saved with this finding, with a fresh session"
                            + (usedRole.isEmpty() ? "" : " for the role \"" + usedRole + "\"") + ". Judge whether it is still vulnerable."
                            : text;
                    Outcome o = process(p, selected, why, List.of(f.id), usedRole, sink);
                    summaries.add(o.summary);
                    board.add(new String[]{f.ref, o.verdict, f.title});
                    ok &= o.ok;
                    if (url == null) url = o.url;
                }
                if (board.size() > 1) {
                    String board_ = resultsTable(board);
                    sink.log("info", board_);
                    summaries.add(0, board_);
                }
                finish.done(summaries, url, ok);
            });
        };
        replay.addActionListener(e -> doReplay.run());
        retestAll.addActionListener(e -> {
            List<FindingRow> all = new ArrayList<>();
            for (FindingRow f : model.all) if (f.open && f.saved > 0) all.add(f);
            if (all.isEmpty() || busy[0]) return;
            int ok = JOptionPane.showConfirmDialog(dialog, "Replay and retest " + all.size() + " open finding(s) that have saved requests?\n\n"
                            + "PenRep logs in with the session role (or each request's saved role), sends up to 5 saved requests per finding "
                            + "to the target and runs one AI retest per finding, one after the other (about 30-60 seconds each).",
                    NAME + " - retest all", JOptionPane.OK_CANCEL_OPTION, JOptionPane.QUESTION_MESSAGE);
            if (ok != JOptionPane.OK_OPTION) return;
            model.checked.clear();
            for (FindingRow f : all) model.checked.add(f.id);
            model.refilter();
            doReplay.run();
        });
        repeater.addActionListener(e -> {
            ProjectItem selected = projects.getSelectedValue();
            if (selected == null || selected.id == null) return;
            String dialogRole = role(roleBox);
            List<FindingRow> picked = new ArrayList<>();
            for (int r : table.getSelectedRows()) {
                FindingRow f = model.rows.get(table.convertRowIndexToModel(r));
                if (f.saved > 0) picked.add(f);
            }
            activity.setForeground(UIManager.getColor("TextArea.foreground"));
            activity.setText("");
            status.setForeground(Color.GRAY);
            status.setText("Getting a fresh session and opening in Repeater...");
            pool.submit(() -> {
                int opened = 0;
                String error = null;
                for (FindingRow f : picked) {
                    sink.log("info", f.ref + " " + f.title);
                    try {
                        List<Object> reqs = Json.list(client().savedRequests(f.id).get("requests"));
                        for (Object o : reqs) {
                            Map<String, Object> r = Json.obj(o);
                            String reqUrl = Json.str(r.get("url"));
                            String role = Json.str(r.get("role")).isEmpty() ? dialogRole : Json.str(r.get("role"));
                            byte[] raw = withSession(selected.id, role, reqUrl, Base64.getDecoder().decode(Json.str(r.get("request_b64"))), false, dialog, sink);
                            opened++;
                            HttpRequest request = HttpRequest.httpRequest(LoginFlows.service(reqUrl), ByteArray.byteArray(raw));
                            api.repeater().sendToRepeater(request, reqs.size() > 1 ? f.ref + " (" + opened + ")" : f.ref);
                        }
                    } catch (PenRepClient.PenRepException | RuntimeException ex) {
                        error = f.ref + ": " + ex.getMessage();
                        sink.log("error", error);
                    }
                }
                String msg = error != null ? error : "Opened " + opened + " request(s) in Repeater. Replay, then send the result back with Retest ticked.";
                boolean failed = error != null;
                SwingUtilities.invokeLater(() -> {
                    status.setForeground(failed ? new Color(0xC0392B) : new Color(0x1E8449));
                    status.setText(msg);
                });
            });
        });
        send.addActionListener(e -> doSend.run());
        cancel.addActionListener(e -> dialog.dispose());
        openWeb.addActionListener(e -> {
            if (openUrl[0] != null) browse(openUrl[0]);
        });
        dialog.getRootPane().registerKeyboardAction(e -> dialog.dispose(), KeyStroke.getKeyStroke(KeyEvent.VK_ESCAPE, 0),
                JComponent.WHEN_IN_FOCUSED_WINDOW);
        prompt.getInputMap().put(KeyStroke.getKeyStroke(KeyEvent.VK_ENTER, InputEvent.CTRL_DOWN_MASK), "send");
        prompt.getActionMap().put("send", new AbstractAction() {
            private static final long serialVersionUID = 1L;

            @Override
            public void actionPerformed(ActionEvent e) {
                if (send.isEnabled()) doSend.run();
            }
        });

        pool.submit(() -> {
            try {
                Map<String, Object> data = client().projects();
                List<ProjectItem> items = new ArrayList<>();
                for (Object o : Json.list(data.get("projects"))) {
                    Map<String, Object> p = Json.obj(o);
                    String code = Json.str(p.get("code"));
                    String label = (code.isEmpty() ? "" : "[" + code + "] ") + Json.str(p.get("name"));
                    items.add(new ProjectItem(Json.str(p.get("id")), label));
                }
                SwingUtilities.invokeLater(() -> {
                    allProjects.clear();
                    allProjects.addAll(items);
                    if (items.isEmpty()) {
                        status.setText("No projects where you can add findings.");
                        return;
                    }
                    filterProjects.run();
                    String last = pref(KEY_PROJECT);
                    ProjectItem pick = items.stream().filter(it -> it.id.equals(last)).findFirst().orElse(items.get(0));
                    projects.setSelectedValue(pick, true);
                    search.requestFocusInWindow();
                });
            } catch (PenRepClient.PenRepException ex) {
                SwingUtilities.invokeLater(() -> {
                    status.setForeground(new Color(0xC0392B));
                    status.setText("Could not load projects: " + ex.getMessage());
                });
            }
        });

        api.userInterface().applyThemeToComponent(dialog);
        dialog.pack();
        dialog.setMinimumSize(dialog.getSize());
        dialog.setLocationRelativeTo(owner);
        dialog.setVisible(true);
    }

    private static String role(JComboBox<String> box) {
        Object o = box.getSelectedItem();
        return o == null || NO_ROLE.equals(o) ? "" : o.toString().trim();
    }

    /** The saved request carrying a fresh session for the role (login flow, else Proxy history, else unchanged). */
    private byte[] withSession(String projectId, String role, String url, byte[] raw, boolean fresh, Component parent, Sink sink) {
        LoginFlows.Acquired a = flows.acquire(projectId, role, url, fresh, parent, line -> sink.log("step", line));
        for (String w : a.warnings) sink.log("step", "Warning: " + w);
        if (a.session == null) {
            sink.log("step", "No session found (no login flow, nothing in Proxy history); using the request as it was saved");
            return raw;
        }
        List<String> changes = new ArrayList<>();
        String out = SessionManager.apply(SessionManager.str(raw), url, a.session, changes);
        sink.log("step", "Session from " + a.source + (changes.isEmpty() ? ": nothing to replace in the request" : ": replaced " + String.join(", ", changes)));
        return SessionManager.bytes(out);
    }

    private interface Finish {
        void done(List<String> summaries, String url, boolean ok);
    }

    // ---------- processing ----------
    private static List<List<Integer>> ranges(List<Marker> markers, Range extra) {
        List<List<Integer>> out = new ArrayList<>();
        if (markers != null) {
            for (Marker m : markers) {
                if (out.size() < 40) out.add(List.of(m.range().startIndexInclusive(), m.range().endIndexExclusive()));
            }
        }
        if (extra != null && extra.endIndexExclusive() > extra.startIndexInclusive()) {
            out.add(List.of(extra.startIndexInclusive(), extra.endIndexExclusive()));
        }
        return out;
    }

    private Map<String, Object> buildPayload(Payload p, String projectId, String prompt, List<String> retest, String role) {
        Base64.Encoder b64 = Base64.getEncoder();
        List<Map<String, Object>> items = new ArrayList<>();
        for (int i = 0; i < p.items.size(); i++) {
            HttpRequestResponse rr = p.items.get(i);
            boolean editorItem = i == 0 && p.selection != null;
            Range reqSel = editorItem && p.selectionContext == MessageEditorHttpRequestResponse.SelectionContext.REQUEST ? p.selection : null;
            Range respSel = editorItem && p.selectionContext == MessageEditorHttpRequestResponse.SelectionContext.RESPONSE ? p.selection : null;
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("url", rr.request().url());
            item.put("request_b64", b64.encodeToString(rr.request().toByteArray().getBytes()));
            item.put("request_markers", ranges(rr.requestMarkers(), reqSel));
            if (rr.response() != null) {
                item.put("response_b64", b64.encodeToString(rr.response().toByteArray().getBytes()));
                item.put("response_markers", ranges(rr.responseMarkers(), respSel));
            }
            items.add(item);
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("project_id", projectId);
        body.put("prompt", prompt);
        body.put("items", items);
        if (!retest.isEmpty()) body.put("retest_finding_ids", retest);
        if (!pref(KEY_MODEL).isEmpty()) body.put("model", pref(KEY_MODEL));
        if (role != null && !role.isEmpty()) body.put("role", role);
        if (p.issue != null) {
            AuditIssue is = p.issue;
            Map<String, Object> issue = new LinkedHashMap<>();
            issue.put("name", nz(is.name()));
            issue.put("severity", is.severity() == null ? "" : is.severity().name());
            issue.put("confidence", is.confidence() == null ? "" : is.confidence().name());
            issue.put("detail", nz(is.detail()));
            issue.put("remediation", nz(is.remediation()));
            if (is.definition() != null) {
                issue.put("background", nz(is.definition().background()));
                issue.put("remediation_background", nz(is.definition().remediation()));
            }
            body.put("issue", issue);
        }
        return body;
    }

    private static String nz(String s) {
        return s == null ? "" : s;
    }

    /** Receives the job's progress and the AI's reasoning, line by line. */
    private interface Sink {
        void log(String kind, String text);
    }

    private static final class Outcome {
        final boolean ok;
        final String summary;
        final String url;
        /** For retests: fixed / not fixed / partially fixed / inconclusive / error. */
        final String verdict;

        Outcome(boolean ok, String summary, String url) {
            this(ok, summary, url, ok ? "done" : "error");
        }

        Outcome(boolean ok, String summary, String url, String verdict) {
            this.ok = ok;
            this.summary = summary;
            this.url = url;
            this.verdict = verdict;
        }
    }

    /** Bulk retest summary: one line per finding, verdicts aligned, then the counts. */
    static String resultsTable(List<String[]> board) {
        int w = 4;
        for (String[] b : board) w = Math.max(w, b[0].length());
        Map<String, Integer> counts = new LinkedHashMap<>();
        StringBuilder sb = new StringBuilder("Retest results\n");
        for (String[] b : board) {
            sb.append(String.format("%-" + w + "s  %-17s %s%n", b[0], b[1], b[2]));
            counts.merge(b[1], 1, Integer::sum);
        }
        List<String> parts = new ArrayList<>();
        for (Map.Entry<String, Integer> e : counts.entrySet()) parts.add(e.getValue() + " " + e.getKey());
        return sb.append("Total: ").append(String.join(", ", parts)).toString();
    }

    private Outcome process(Payload p, ProjectItem project, String prompt, List<String> retest, String role, Sink sink) {
        String what = p.issue != null ? "issue \"" + p.issue.name() + "\"" : p.items.size() + " request(s)";
        PenRepClient client = client();
        try {
            api.logging().logToOutput("Sending " + what + " to " + project.label + "...");
            sink.log("step", "Sending " + what + " to " + project.label);
            for (HttpRequestResponse rr : p.items) {
                String req = SessionManager.str(rr.request().toByteArray().getBytes());
                String resp = rr.response() == null ? null : SessionManager.str(rr.response().toByteArray().getBytes());
                String expired = SessionManager.expiredJwt(req, SessionManager.answeredAt(resp));
                if (expired != null) {
                    sink.log("step", "Warning: " + expired + ". If the server rejected it, use Replay & retest with a login flow.");
                    break;
                }
            }
            Map<String, Object> body = buildPayload(p, project.id, prompt, retest, role);
            String job = client.send(body);
            long deadline = System.currentTimeMillis() + JOB_TIMEOUT_MS;
            int shown = 0;
            while (System.currentTimeMillis() < deadline) {
                Thread.sleep(1500);
                Map<String, Object> state = client.job(job);
                List<Object> log = Json.list(state.get("log"));
                for (; shown < log.size(); shown++) {
                    Map<String, Object> e = Json.obj(log.get(shown));
                    String kind = Json.str(e.get("kind"));
                    String text = Json.str(e.get("text"));
                    sink.log(kind, text);
                    api.logging().logToOutput("  [" + kind + "] " + text);
                }
                String status = Json.str(state.get("status"));
                if ("done".equals(status)) {
                    return done(client, Json.obj(state.get("result")), sink);
                }
                if ("error".equals(status)) {
                    return fail(what, Json.str(state.get("error")), sink, shown > 0);
                }
            }
            return fail(what, "PenRep is still working on it; check the project in a minute.", sink, false);
        } catch (PenRepClient.PenRepException e) {
            return fail(what, e.getMessage(), sink, false);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return new Outcome(false, "Interrupted", null);
        } catch (RuntimeException e) {
            api.logging().logToError(e);
            return fail(what, e.toString(), sink, false);
        }
    }

    private Outcome done(PenRepClient client, Map<String, Object> r, Sink sink) {
        List<Object> results = Json.list(r.get("results"));
        if (results.isEmpty()) {
            results = new ArrayList<>(List.of(r));
        }
        StringBuilder msg = new StringBuilder();
        for (Object o : results) {
            Map<String, Object> one = Json.obj(o);
            if (msg.length() > 0) {
                msg.append("\n\n");
            }
            msg.append(describe(one)).append("\n").append(client.findingUrl(Json.str(one.get("path"))));
            api.logging().raiseInfoEvent("PenRep: " + summary(one));
        }
        for (Object e : Json.list(r.get("errors"))) {
            msg.append("\n\nNot processed: ").append(Json.str(e));
        }
        api.logging().logToOutput(msg.toString());
        sink.log("info", "Summary\n" + msg);
        Set<String> verdicts = new LinkedHashSet<>();
        for (Object o : results) {
            Map<String, Object> one = Json.obj(o);
            String v = Json.str(one.get("retest_result")).replace('_', ' ');
            verdicts.add(v.isEmpty() ? Json.str(one.get("action")) : v);
        }
        return new Outcome(true, msg.toString(), client.findingUrl(Json.str(r.get("path"))), String.join(", ", verdicts));
    }

    private static String describe(Map<String, Object> r) {
        String action = Json.str(r.get("action"));
        String result = Json.str(r.get("retest_result")).replace('_', ' ');
        String heading = action.startsWith("retest")
                ? ("retest".equals(action) ? "Retest recorded (" + result + ") on:\n" : "Added to today's retest (" + result + ") of:\n")
                : "merged".equals(action) ? "Added to existing finding:\n" : "Finding created:\n";
        StringBuilder msg = new StringBuilder(heading).append(Json.str(r.get("ref"))).append(" ").append(Json.str(r.get("title")))
                .append("\nSeverity: ").append(Json.str(r.get("severity")));
        Map<String, Object> template = Json.obj(r.get("template"));
        if (!template.isEmpty()) {
            boolean isNew = Boolean.TRUE.equals(template.get("new"));
            msg.append(isNew ? "\nNew library template (AI draft - needs review): " : "\nLibrary template: ").append(Json.str(template.get("title")));
        }
        return msg.toString();
    }

    private static String summary(Map<String, Object> r) {
        String action = Json.str(r.get("action"));
        String finding = Json.str(r.get("ref")) + " " + Json.str(r.get("title"));
        if (action.startsWith("retest")) {
            return "retest " + Json.str(r.get("retest_result")).replace('_', ' ') + " for " + finding;
        }
        return ("merged".equals(action) ? "added to " : "created ") + finding;
    }

    private Outcome fail(String what, String error, Sink sink, boolean alreadyLogged) {
        api.logging().raiseErrorEvent("PenRep: sending " + what + " failed: " + error);
        if (!alreadyLogged) sink.log("error", error);
        sink.log("info", "Nothing else was recorded for " + what + ".");
        return new Outcome(false, "Sending " + what + " to PenRep failed:\n" + error, null,
                error != null && error.toLowerCase(Locale.ROOT).contains("inconclusive") ? "inconclusive" : "error");
    }

    private void notify(String message, String url, int type) {
        SwingUtilities.invokeLater(() -> {
            Frame owner = api.userInterface().swingUtils().suiteFrame();
            Object[] options = url != null ? new Object[]{"Open in PenRep", "Close"} : new Object[]{"Close"};
            JOptionPane pane = new JOptionPane(message, type, JOptionPane.DEFAULT_OPTION, null, options, options[0]);
            JDialog d = pane.createDialog(owner, NAME);
            d.setModal(false);
            pane.addPropertyChangeListener(JOptionPane.VALUE_PROPERTY, e -> {
                if ("Open in PenRep".equals(pane.getValue()) && url != null) browse(url);
                d.dispose();
            });
            api.userInterface().applyThemeToComponent(d);
            d.setVisible(true);
        });
    }

    private void browse(String url) {
        try {
            Desktop.getDesktop().browse(URI.create(url));
        } catch (Exception e) {
            api.logging().logToOutput("Open " + url);
        }
    }

    // ---------- settings tab ----------
    private static JPanel flowRow(Component... parts) {
        JPanel p = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 0));
        p.setOpaque(false);
        for (Component part : parts) {
            if (p.getComponentCount() > 0) p.add(Box.createHorizontalStrut(8));
            p.add(part);
        }
        return p;
    }

    private JComponent settingsPanel() {
        JTextField url = new JTextField(pref(KEY_URL).isEmpty() ? "http://localhost:3000" : pref(KEY_URL), 36);
        JPasswordField token = new JPasswordField(pref(KEY_TOKEN), 36);
        JButton save = new JButton("Save connection");
        JButton test = new JButton("Test connection");
        JLabel status = new JLabel(" ");
        DefaultComboBoxModel<ProjectItem> models = new DefaultComboBoxModel<>();
        JComboBox<ProjectItem> modelBox = new JComboBox<>(models);
        JButton refreshModels = new JButton("Refresh list");
        JLabel modelStatus = new JLabel("Used for all Send to PenRep requests from this Burp. The list comes from the PenRep server.");
        modelStatus.setForeground(Color.GRAY);
        boolean[] filling = {true};
        models.addElement(new ProjectItem(pref(KEY_MODEL), pref(KEY_MODEL).isEmpty() ? "Server default" : pref(KEY_MODEL)));
        filling[0] = false;
        modelBox.addActionListener(e -> {
            ProjectItem it = (ProjectItem) modelBox.getSelectedItem();
            if (!filling[0] && it != null) prefs.setString(KEY_MODEL, it.id);
        });
        Runnable loadModels = () -> {
            modelStatus.setForeground(Color.GRAY);
            modelStatus.setText("Loading models...");
            pool.submit(() -> {
                try {
                    Map<String, Object> data = client().models();
                    List<ProjectItem> items = new ArrayList<>();
                    items.add(new ProjectItem("", "Server default (" + Json.str(data.get("default")) + ")"));
                    for (Object o : Json.list(data.get("models"))) {
                        Map<String, Object> m = Json.obj(o);
                        items.add(new ProjectItem(Json.str(m.get("id")), Json.str(m.get("name")) + " (" + Json.str(m.get("id")) + ")"));
                    }
                    SwingUtilities.invokeLater(() -> {
                        filling[0] = true;
                        models.removeAllElements();
                        String current = pref(KEY_MODEL);
                        ProjectItem pick = items.get(0);
                        for (ProjectItem it : items) {
                            models.addElement(it);
                            if (it.id.equals(current)) pick = it;
                        }
                        modelBox.setSelectedItem(pick);
                        filling[0] = false;
                        if (!pick.id.equals(current)) prefs.setString(KEY_MODEL, pick.id);
                        modelStatus.setForeground(Color.GRAY);
                        modelStatus.setText((items.size() - 1) + " models available. The choice is saved immediately.");
                    });
                } catch (PenRepClient.PenRepException ex) {
                    SwingUtilities.invokeLater(() -> {
                        modelStatus.setForeground(new Color(0xC0392B));
                        modelStatus.setText("Could not load models: " + ex.getMessage());
                    });
                }
            });
        };
        refreshModels.addActionListener(e -> loadModels.run());
        if (!pref(KEY_URL).isEmpty() && !pref(KEY_TOKEN).isEmpty()) loadModels.run();

        save.addActionListener(e -> {
            prefs.setString(KEY_URL, url.getText().trim());
            prefs.setString(KEY_TOKEN, new String(token.getPassword()).trim());
            status.setForeground(new Color(0x1E8449));
            status.setText("Connection saved. Use \"Test connection\" to check it.");
            loadModels.run();
            if (hlLoader != null) hlLoader.run();
            highlighter.invalidate();
        });

        // Tests the values currently typed in, whether or not they are saved yet.
        test.addActionListener(e -> {
            PenRepClient tester = new PenRepClient(url.getText(), new String(token.getPassword()));
            status.setForeground(Color.GRAY);
            status.setText("Testing...");
            pool.submit(() -> {
                String text;
                Color color;
                try {
                    Map<String, Object> data = tester.projects();
                    Map<String, Object> user = Json.obj(data.get("user"));
                    text = "Connected as " + Json.str(user.get("full_name")) + " (" + Json.str(user.get("username")) + ") - "
                            + Json.list(data.get("projects")).size() + " project(s) available.";
                    color = new Color(0x1E8449);
                } catch (PenRepClient.PenRepException ex) {
                    text = ex.getMessage();
                    color = new Color(0xC0392B);
                }
                String t = text;
                Color col = color;
                SwingUtilities.invokeLater(() -> {
                    status.setForeground(col);
                    status.setText(t);
                });
            });
        });

        // Plain text only: Burp disables HTML rendering in Swing labels.
        JPanel form = new JPanel(new GridBagLayout());
        GridBagConstraints c = new GridBagConstraints();
        c.anchor = GridBagConstraints.WEST;
        c.insets = new Insets(4, 4, 4, 8);
        c.gridx = 0;
        c.gridy = 0;
        c.gridwidth = 2;
        JLabel title = new JLabel("PenRep connection");
        title.setFont(title.getFont().deriveFont(Font.BOLD, title.getFont().getSize() + 4f));
        form.add(title, c);
        c.gridy++;
        form.add(new JLabel("Create a \"Read & write\" API token in PenRep under My account > API tokens & MCP."), c);
        c.gridwidth = 1;
        c.gridy++;
        form.add(new JLabel("PenRep URL"), c);
        c.gridx = 1;
        c.fill = GridBagConstraints.HORIZONTAL;
        form.add(url, c);
        c.gridx = 0;
        c.gridy++;
        c.fill = GridBagConstraints.NONE;
        form.add(new JLabel("API token"), c);
        c.gridx = 1;
        c.fill = GridBagConstraints.HORIZONTAL;
        form.add(token, c);
        c.gridy++;
        c.fill = GridBagConstraints.NONE;
        form.add(flowRow(save, test), c);
        c.gridy++;
        form.add(status, c);
        c.gridx = 0;
        c.gridy++;
        c.gridwidth = 2;
        c.insets = new Insets(18, 4, 4, 8);
        JLabel aiTitle = new JLabel("AI model");
        aiTitle.setFont(aiTitle.getFont().deriveFont(Font.BOLD, aiTitle.getFont().getSize() + 2f));
        form.add(aiTitle, c);
        c.insets = new Insets(4, 4, 4, 8);
        c.gridwidth = 1;
        c.gridy++;
        form.add(new JLabel("Model"), c);
        c.gridx = 1;
        JPanel modelRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 0));
        modelRow.setOpaque(false);
        modelRow.add(modelBox);
        modelRow.add(Box.createHorizontalStrut(8));
        modelRow.add(refreshModels);
        form.add(modelRow, c);
        c.gridy++;
        form.add(modelStatus, c);
        c.gridx = 0;
        c.gridy++;
        c.gridwidth = 2;
        c.insets = new Insets(18, 4, 4, 8);
        JLabel hlTitle = new JLabel("Proxy highlighting");
        hlTitle.setFont(hlTitle.getFont().deriveFont(Font.BOLD, hlTitle.getFont().getSize() + 2f));
        form.add(hlTitle, c);
        c.insets = new Insets(4, 4, 4, 8);
        c.gridwidth = 1;
        c.gridy++;
        form.add(new JLabel("Project"), c);
        c.gridx = 1;
        DefaultComboBoxModel<ProjectItem> hlModel = new DefaultComboBoxModel<>();
        JComboBox<ProjectItem> hlProject = new JComboBox<>(hlModel);
        hlProject.setPrototypeDisplayValue(new ProjectItem("", "[CODE] A project name of a typical length here"));
        form.add(hlProject, c);
        c.gridy++;
        JCheckBox hlOn = new JCheckBox("Highlight and annotate new Proxy traffic to endpoints that already have a finding in this project",
                "1".equals(pref(KEY_HL_ON)));
        hlOn.setOpaque(false);
        form.add(hlOn, c);
        c.gridy++;
        JButton hlHistory = new JButton("Annotate existing Proxy history");
        JButton hlClear = new JButton("Remove PenRep highlights");
        JPanel hlRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 0));
        hlRow.setOpaque(false);
        hlRow.add(hlHistory);
        hlRow.add(Box.createHorizontalStrut(8));
        hlRow.add(hlClear);
        form.add(hlRow, c);
        c.gridy++;
        JLabel hlStatus = new JLabel("Colour: red = critical/high, orange = medium, yellow = low, cyan = info, green = fixed. The note names the finding.");
        hlStatus.setForeground(Color.GRAY);
        form.add(hlStatus, c);
        boolean[] hlFilling = {false};
        hlProject.addActionListener(e -> {
            ProjectItem it = (ProjectItem) hlProject.getSelectedItem();
            if (hlFilling[0] || it == null) return;
            prefs.setString(KEY_HL_PROJECT, it.id);
            highlighter.invalidate();
        });
        hlOn.addActionListener(e -> {
            prefs.setString(KEY_HL_ON, hlOn.isSelected() ? "1" : "");
            highlighter.invalidate();
        });
        java.util.function.BiConsumer<String, Color> hlSay = (text, color) -> SwingUtilities.invokeLater(() -> {
            hlStatus.setForeground(color);
            hlStatus.setText(text);
        });
        hlHistory.addActionListener(e -> {
            if (pref(KEY_HL_PROJECT).isEmpty()) {
                hlSay.accept("Pick a project first.", new Color(0xC0392B));
                return;
            }
            hlSay.accept("Loading the project's findings and annotating Proxy history...", Color.GRAY);
            pool.submit(() -> {
                try {
                    EndpointIndex idx = highlighter.load();
                    int n = highlighter.annotateHistory(idx, false);
                    hlSay.accept(idx.size() + " endpoint(s) from " + idx.findings() + " finding(s); " + n + " Proxy history item(s) annotated.",
                            new Color(0x1E8449));
                } catch (PenRepClient.PenRepException | RuntimeException ex) {
                    hlSay.accept("Could not annotate: " + ex.getMessage(), new Color(0xC0392B));
                }
            });
        });
        hlClear.addActionListener(e -> pool.submit(() -> {
            highlighter.annotateHistory(null, true);
            hlSay.accept("PenRep notes and highlights removed from Proxy history (highlights you set yourself are kept).", Color.GRAY);
        }));
        hlLoader = () -> pool.submit(() -> {
            try {
                List<ProjectItem> items = new ArrayList<>();
                for (Object o : Json.list(client().projects().get("projects"))) {
                    Map<String, Object> p = Json.obj(o);
                    String code = Json.str(p.get("code"));
                    items.add(new ProjectItem(Json.str(p.get("id")), (code.isEmpty() ? "" : "[" + code + "] ") + Json.str(p.get("name"))));
                }
                SwingUtilities.invokeLater(() -> {
                    hlFilling[0] = true;
                    hlModel.removeAllElements();
                    String want = pref(KEY_HL_PROJECT).isEmpty() ? pref(KEY_PROJECT) : pref(KEY_HL_PROJECT);
                    ProjectItem pick = items.isEmpty() ? null : items.get(0);
                    for (ProjectItem it : items) {
                        hlModel.addElement(it);
                        if (it.id.equals(want)) pick = it;
                    }
                    hlProject.setSelectedItem(pick);
                    hlFilling[0] = false;
                    if (pick != null && !pick.id.equals(pref(KEY_HL_PROJECT))) {
                        prefs.setString(KEY_HL_PROJECT, pick.id);
                        highlighter.invalidate();
                    }
                });
            } catch (PenRepClient.PenRepException ex) {
                hlSay.accept("Could not load projects: " + ex.getMessage(), new Color(0xC0392B));
            }
        });
        if (!pref(KEY_URL).isEmpty() && !pref(KEY_TOKEN).isEmpty()) hlLoader.run();
        c.gridx = 0;
        c.gridy++;
        c.gridwidth = 2;
        c.insets = new Insets(18, 4, 4, 8);
        JLabel clTitle = new JLabel("Checklist");
        clTitle.setFont(clTitle.getFont().deriveFont(Font.BOLD, clTitle.getFont().getSize() + 2f));
        form.add(clTitle, c);
        c.insets = new Insets(4, 4, 4, 8);
        c.gridy++;
        JButton clRun = new JButton("Run checklist on Proxy history...");
        clRun.addActionListener(e -> {
            if (pref(KEY_URL).isEmpty() || pref(KEY_TOKEN).isEmpty()) {
                JOptionPane.showMessageDialog(api.userInterface().swingUtils().suiteFrame(),
                        "Set the PenRep URL and API token above first.", NAME, JOptionPane.WARNING_MESSAGE);
                return;
            }
            runner.show(List.of());
        });
        JLabel clInfo = new JLabel("The AI checks the project's checklist controls against the newest request to each in-scope endpoint.");
        clInfo.setForeground(Color.GRAY);
        form.add(flowRow(clRun, clInfo), c);
        c.gridx = 0;
        c.gridy++;
        c.gridwidth = 2;
        c.fill = GridBagConstraints.HORIZONTAL;
        c.insets = new Insets(18, 4, 4, 8);
        JTextArea usage = new JTextArea(
                "How to use\n"
                + "1. Right-click a request (Proxy, Repeater, Target, Logger) or a scanner issue and choose \"Send to PenRep\".\n"
                + "2. Search for the project and optionally describe what you found.\n"
                + "3. To retest, tick Retest next to the finding(s) in the dialog. \"Open in Repeater\" reloads the "
                + "request that identified a finding so you can replay it; \"Replay & retest\" replays it and sends the result "
                + "to PenRep in one click. \"Retest all\" does that for every open finding that has a saved request and shows "
                + "a table of fixed / not fixed / partially fixed results.\n"
                + "4. Fresh sessions: select the requests of a login (login page, credentials, MFA...) in Proxy history, right-click > "
                + "\"Save as PenRep login flow\" and name the role (any name: Customer, Teller, Admin...). Click \"Analyse with AI\" "
                + "and the AI works out what each step does, which values (CSRF tokens, tickets...) must be taken fresh from earlier "
                + "responses, where the session token is, and whether a person must type a code (SMS/email OTP) or the login cannot "
                + "be replayed (CAPTCHA, push approval...). Passwords are masked before anything is sent to the AI. Before a replay PenRep logs in with that "
                + "flow (asking you for a new one-time code if needed) and puts the new cookies/tokens into the saved request. "
                + "Without a flow, the newest session in Proxy history is used.\n"
                + "5. Proxy highlighting (below): new Proxy traffic to an endpoint that already has a finding is coloured by "
                + "severity and annotated with the finding, so you don't report it twice.\n"
                + "6. Run checklist: right-click requests > \"Run PenRep checklist\" (or use the button above for Proxy history). "
                + "Passive controls are judged from the captured traffic only. Active controls get probe requests that you review, "
                + "edit and approve one by one; only approved probes are sent. Nothing is recorded until you tick the verdicts "
                + "and click Record: a Fail becomes a finding with the evidence, or is added to the control's existing finding.\n\n"
                + "PenRep's AI identifies the vulnerability, uses the matching library template (or drafts a new one), writes the "
                + "finding in the house style and attaches the request/response as a screenshot. If the project "
                + "already has that vulnerability, the request is added to the existing finding instead. Retests are "
                + "judged from the traffic; an expired session is reported, not recorded. The dialog stays open and shows the AI's "
                + "reasoning for each decision.", 10, 80);
        usage.setEditable(false);
        usage.setFocusable(false);
        usage.setOpaque(false);
        usage.setLineWrap(true);
        usage.setWrapStyleWord(true);
        usage.setFont(UIManager.getFont("Label.font"));
        form.add(usage, c);

        JPanel outer = new JPanel(new BorderLayout());
        outer.setBorder(BorderFactory.createEmptyBorder(16, 16, 16, 16));
        outer.add(form, BorderLayout.NORTH);
        api.userInterface().applyThemeToComponent(outer);
        return outer;
    }
}
