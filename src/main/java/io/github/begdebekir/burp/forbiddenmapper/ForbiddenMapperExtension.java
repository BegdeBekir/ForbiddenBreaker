package io.github.begdebekir.burp.forbiddenmapper;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import io.github.begdebekir.burp.common.Issues;
import io.github.begdebekir.burp.common.Net;
import io.github.begdebekir.burp.common.ResultsTable;
import io.github.begdebekir.burp.common.Text;
import io.github.begdebekir.burp.common.Ui;
import io.github.begdebekir.burp.common.Workers;

import javax.swing.*;
import javax.swing.tree.DefaultMutableTreeNode;
import javax.swing.tree.DefaultTreeCellRenderer;
import javax.swing.tree.DefaultTreeModel;
import java.awt.*;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * ForbiddenMapper — content discovery behind a 401/403 and access-control consistency checking.
 *
 * <p>For a forbidden path (e.g. {@code /admin} → 403) it first learns how the application answers random,
 * definitely-absent siblings, so it can tell "exists but you may not see it" from "does not exist". It then requests
 * a word list of children under the forbidden area, classifies each with that oracle, shows the existing ones as a
 * tree, and reports a child that serves content while its parent is protected ("access control enforced on the parent
 * but not on a child"), plus the same gap on alternate routes to a protected child. It does not mutate requests to
 * evade the block: it maps what is there and checks that enforcement is consistent.</p>
 */
public class ForbiddenMapperExtension implements BurpExtension {
    static final String NAME = "ForbiddenMapper";
    static final String ISSUE_CHILD = "Access control enforced on the parent but not on a child (ForbiddenMapper)";
    static final String ISSUE_ALT = "Access control inconsistent across alternate routes (ForbiddenMapper)";
    static final int ABSENT_SAMPLES = 3;

    private MontoyaApi api;
    private ExecutorService pool;
    private ResultsTable table;
    private final AreaTree areaTree = new AreaTree();
    private JTree tree;
    private DefaultTreeModel treeModel;
    private final AtomicBoolean treePending = new AtomicBoolean();

    private final AtomicInteger rowNo = new AtomicInteger();
    private final AtomicInteger probes = new AtomicInteger();
    private final AtomicInteger existing = new AtomicInteger();
    private final AtomicInteger findings = new AtomicInteger();
    private final AtomicInteger stopGen = new AtomicInteger();

    private JTextArea customWords;
    private JCheckBox builtin;
    private JCheckBox onlyExisting;
    private JCheckBox testAlternates;
    private JCheckBox reportIssues;
    private JCheckBox inScopeOnly;
    private JSpinner delayMs;
    private JSpinner maxRequests;
    private JSpinner depth;
    private JLabel stats;

    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        api.extension().setName(NAME);
        pool = Workers.pool(api, "forbiddenmapper", 2);
        SwingUtilities.invokeLater(() -> {
            JComponent ui = buildUi();
            Ui.themed(api, ui);
            api.userInterface().registerSuiteTab(NAME, ui);
        });
        api.userInterface().registerContextMenuItemsProvider(new Menu());
        api.extension().registerUnloadingHandler(() -> {
            stopGen.incrementAndGet();
            if (pool != null) pool.shutdownNow();
            try {
                if (table != null) table.saveNow();
            } catch (Throwable t) {
                api.logging().logToError("ForbiddenMapper: could not save results: " + sw(t));
            }
        });
        api.logging().logToOutput(NAME + " loaded — right-click a 401/403 request and choose "
                + "\"ForbiddenMapper: map the area behind this path\".");
    }

    // ------------------------------------------------------------------ UI

    private JComponent buildUi() {
        Font mono = Ui.mono(api);
        customWords = Ui.area(6, Ui.pref(api, "fm.words", "# Extra words, one per line (added to the built-in list).\n"
                + "# Multi-segment words are fine: api/v3/users\n"), mono);
        builtin = new JCheckBox("Use the built-in admin/API list (" + Wordlist.BUILTIN.size() + " words)", Ui.prefBool(api, "fm.builtin", true));
        onlyExisting = new JCheckBox("List only paths that exist", Ui.prefBool(api, "fm.only", true));
        testAlternates = new JCheckBox("Check alternate routes of protected children", Ui.prefBool(api, "fm.alt", true));
        reportIssues = new JCheckBox("Report confirmed gaps as Burp issues", Ui.prefBool(api, "fm.issues", true));
        inScopeOnly = new JCheckBox("Only in-scope targets", Ui.prefBool(api, "fm.scope", true));
        delayMs = new JSpinner(new SpinnerNumberModel(parseInt(Ui.pref(api, "fm.delay", "0"), 0), 0, 10000, 50));
        maxRequests = new JSpinner(new SpinnerNumberModel(parseInt(Ui.pref(api, "fm.max", "800"), 800), 20, 100000, 50));
        depth = new JSpinner(new SpinnerNumberModel(Math.max(1, Math.min(3, parseInt(Ui.pref(api, "fm.depth", "1"), 1))), 1, 3, 1));
        stats = new JLabel("Requests: 0 | Existing: 0 | Unprotected: 0");

        JButton save = Ui.button("Save settings", e -> saveSettings());
        JButton load = Ui.button("Load word file…", e -> {
            List<String> l = Ui.loadWordlist(Ui.parent(api, customWords));
            if (l != null) customWords.append((customWords.getText().endsWith("\n") ? "" : "\n") + String.join("\n", l) + "\n");
        });
        JButton stop = Ui.button("Stop", e -> {
            stopGen.incrementAndGet();
            log("stop requested — running maps end after their current request.");
        });

        JPanel left = Ui.stack(Ui.titled("Custom words (children to look for under the forbidden path)", Ui.scroll(customWords)),
                Ui.row(load));
        JPanel right = Ui.stack(
                Ui.row(builtin),
                Ui.row(onlyExisting, testAlternates),
                Ui.row(reportIssues, inScopeOnly),
                Ui.field("Delay between requests (ms): ", delayMs),
                Ui.field("Request budget per map: ", maxRequests),
                Ui.field("Levels to map below the base (1-3): ", depth),
                Ui.row(save, stop, stats));
        JPanel config = new JPanel(new GridLayout(1, 2, 8, 0));
        config.add(left);
        config.add(right);

        table = new ResultsTable(api,
                new String[]{"#", "Area", "Path", "Status", "Length", "Classification", "Confidence", "Detail"},
                new Class<?>[]{Integer.class, String.class, String.class, Integer.class, Integer.class, String.class, String.class, String.class});
        table.persistIn("table");
        table.setReportTitle("ForbiddenMapper — content behind 401/403 and enforcement consistency");
        table.setColumnWidths(45, 240, 240, 55, 65, 130, 85, 460);

        treeModel = new DefaultTreeModel(new DefaultMutableTreeNode("Mapped areas"));
        tree = new JTree(treeModel);
        tree.setCellRenderer(new DefaultTreeCellRenderer() {
            private static final long serialVersionUID = 1L;

            @Override
            public Component getTreeCellRendererComponent(JTree t, Object v, boolean sel, boolean exp, boolean leaf, int row, boolean focus) {
                putClientProperty("html.disable", Boolean.TRUE); // labels come from paths and word lists
                return super.getTreeCellRendererComponent(t, v, sel, exp, leaf, row, focus);
            }
        });
        JButton clearTree = Ui.button("Clear tree", e -> { areaTree.clear(); scheduleTree(); });
        JPanel treePanel = new JPanel(new BorderLayout());
        treePanel.add(Ui.row(new JLabel("Existing paths"), clearTree), BorderLayout.NORTH);
        treePanel.add(new JScrollPane(tree), BorderLayout.CENTER);

        JPanel top = new JPanel(new BorderLayout());
        top.add(Ui.header("ForbiddenMapper — map what is behind a 401/403",
                "Right-click a forbidden path → <b>map the area behind this path</b>. Random absent siblings teach the "
                        + "oracle what <b>NOT-FOUND</b> looks like, so <b>EXISTS-PROTECTED</b> children are told apart; a "
                        + "<b>PUBLIC</b> child under a protected parent is an access-control gap (red)."), BorderLayout.NORTH);
        top.add(config, BorderLayout.CENTER);

        JSplitPane split = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, treePanel, table);
        split.setResizeWeight(0.25);
        JPanel root = new JPanel(new BorderLayout());
        root.add(top, BorderLayout.NORTH);
        root.add(split, BorderLayout.CENTER);
        Ui.later(this::rebuildTreeFromRows); // after the persisted rows have been restored
        return root;
    }

    private void saveSettings() {
        Ui.savePref(api, "fm.words", customWords.getText());
        Ui.savePrefBool(api, "fm.builtin", builtin.isSelected());
        Ui.savePrefBool(api, "fm.only", onlyExisting.isSelected());
        Ui.savePrefBool(api, "fm.alt", testAlternates.isSelected());
        Ui.savePrefBool(api, "fm.issues", reportIssues.isSelected());
        Ui.savePrefBool(api, "fm.scope", inScopeOnly.isSelected());
        Ui.savePref(api, "fm.delay", String.valueOf(delayMs.getValue()));
        Ui.savePref(api, "fm.max", String.valueOf(maxRequests.getValue()));
        Ui.savePref(api, "fm.depth", String.valueOf(depth.getValue()));
    }

    private static int parseInt(String s, int def) {
        try { return Integer.parseInt(s.trim()); } catch (RuntimeException e) { return def; }
    }

    /** Settings captured on the EDT when an action starts, so workers never read Swing components. */
    record Settings(List<String> words, boolean onlyExisting, boolean alternates, boolean issues, boolean scopeOnly,
                    int delay, int max, int depth) {}

    Settings snapshot() {
        List<String> words = new ArrayList<>();
        if (builtin.isSelected()) words.addAll(Wordlist.BUILTIN);
        for (String w : Paths.parseWords(customWords.getText())) if (!words.contains(w)) words.add(w);
        return new Settings(words, onlyExisting.isSelected(), testAlternates.isSelected(), reportIssues.isSelected(),
                inScopeOnly.isSelected(), (Integer) delayMs.getValue(), (Integer) maxRequests.getValue(), (Integer) depth.getValue());
    }

    // ------------------------------------------------------------------ engine

    /** Thrown to end a map early (budget reached, stop pressed, unload). */
    static final class StopMapping extends RuntimeException {
        private static final long serialVersionUID = 1L;

        StopMapping(String why) { super(why, null, false, false); }
    }

    /** One user action: its request template, budget and per-directory oracles. Used by one worker thread. */
    final class Job {
        final HttpRequest template;
        final String origin;
        final Settings s;
        final int gen = stopGen.get();
        int used;
        final Map<String, Oracle> oracles = new HashMap<>();
        final Map<String, List<HttpRequestResponse>> absentEvidence = new HashMap<>();
        final Set<String> tested = new HashSet<>();
        Probe publicRef;
        HttpRequestResponse publicRefRr;

        Job(HttpRequest req, Settings s) {
            this.template = template(req);
            this.origin = Net.origin(req);
            this.s = s;
        }

        HttpRequestResponse send(String path) {
            if (stopGen.get() != gen || Thread.currentThread().isInterrupted()) throw new StopMapping("stopped");
            if (used >= s.max) throw new StopMapping("request budget of " + s.max + " reached");
            used++;
            HttpRequestResponse rr = Net.send(api, template.withPath(path));
            probes.incrementAndGet();
            if (s.delay > 0) Workers.sleep(s.delay);
            updateStats();
            return rr;
        }

        Oracle oracle(String dir) {
            String d = Paths.normalize(dir);
            Oracle o = oracles.get(d);
            if (o != null) return o;
            List<Probe> samples = new ArrayList<>();
            List<HttpRequestResponse> ev = new ArrayList<>();
            for (int i = 0; i < ABSENT_SAMPLES; i++) {
                String p = Paths.join(d, "fm" + Text.rand(10));
                HttpRequestResponse rr = send(p);
                samples.add(probe(rr, p));
                if (rr != null) ev.add(rr);
            }
            o = new Oracle(d, samples, publicRef);
            oracles.put(d, o);
            absentEvidence.put(d, ev);
            return o;
        }

        void loadPublicRef(String exceptPath) {
            if (publicRef != null || Paths.normalize(exceptPath).equals("/")) return;
            publicRefRr = send("/");
            publicRef = probe(publicRefRr, "/");
        }
    }

    /** The user's request turned into a side-effect-free GET template (same headers, so the same session). */
    static HttpRequest template(HttpRequest req) {
        HttpRequest t = req;
        if (!"GET".equalsIgnoreCase(req.method())) {
            t = t.withMethod("GET").withBody("");
            t = Net.removeHeaderAll(t, "Content-Length");
            t = Net.removeHeaderAll(t, "Content-Type");
        }
        for (String h : new String[]{"If-None-Match", "If-Modified-Since", "Range", "If-Range"}) t = Net.removeHeaderAll(t, h);
        return t;
    }

    static Probe probe(HttpRequestResponse rr, String path) {
        if (!Net.ok(rr)) return Probe.none(path);
        return new Probe(path, Net.status(rr), Net.body(rr),
                rr.response().headerValue("Content-Type"), rr.response().headerValue("Location"));
    }

    /** A path known to be protected in this map, with its response (the evidence for a gap below it). */
    record Protected(String path, Probe probe, HttpRequestResponse rr) {}

    /** "Map the area behind this path". Runs on the worker pool. */
    void map(HttpRequestResponse selected, Settings s) {
        HttpRequest req = selected.request();
        String base = Paths.normalize(req.pathWithoutQuery());
        try {
            if (s.scopeOnly && !req.isInScope()) {
                log("skipped " + req.url() + " — not in scope (untick \"Only in-scope targets\" to allow).");
                return;
            }
            Job job = new Job(req, s);
            log("mapping " + job.origin + base + " with " + s.words.size() + " words, budget " + s.max + " requests.");
            HttpRequestResponse baseRr = Net.ok(selected) && "GET".equalsIgnoreCase(req.method()) ? selected : job.send(base);
            job.tested.add(base);
            Probe baseProbe = probe(baseRr, base);
            job.loadPublicRef(base);

            Verdict baseV;
            Oracle parentOracle = null;
            if (base.equals("/")) {
                baseV = new Verdict(baseProbe.isBlocked() ? Kind.EXISTS_PROTECTED : Kind.PUBLIC, Verdict.Confidence.CERTAIN, "site root");
            } else {
                parentOracle = job.oracle(Paths.parent(base));
                baseV = parentOracle.classify(baseProbe, null);
            }
            boolean baseProtected = baseProbe.isBlocked() || baseV.kind() == Kind.EXISTS_PROTECTED;
            Oracle area = job.oracle(base);
            String areaName = job.origin + base;
            addRow(job, areaName, base, baseRr, baseProbe, baseV,
                    "mapping base · " + baseV.reason() + " · inside: " + area.describe()
                            + (baseProtected ? "" : " · base is not protected, so no enforcement gap can be reported"),
                    false, evidence(job, baseRr, "Base", parentOracle, null, null));

            Protected guard = baseProtected ? new Protected(base, baseProbe, baseRr) : null;
            List<Protected> protectedFound = new ArrayList<>();
            if (guard != null) protectedFound.add(guard);
            try {
                mapDir(job, areaName, base, guard, s.words, 1, protectedFound);
                if (s.alternates) alternates(job, areaName, base, protectedFound);
            } catch (StopMapping stop) {
                log("map of " + areaName + " ended early: " + stop.getMessage());
            }
            log("map of " + areaName + " done: " + job.used + " requests.");
        } catch (StopMapping stop) {
            log("map of " + base + " ended early: " + stop.getMessage());
        } catch (Throwable t) {
            log("error mapping " + req.url() + ": " + t);
            api.logging().logToError(sw(t));
        } finally {
            scheduleTree();
        }
    }

    private void mapDir(Job job, String area, String dir, Protected guard, List<String> words, int level,
                        List<Protected> protectedFound) {
        Map<String, Kind> children = new LinkedHashMap<>();
        Map<String, Protected> childGuards = new HashMap<>();
        for (String w : words) {
            String path = Paths.join(dir, w);
            if (!job.tested.add(path)) continue;
            Oracle o = job.oracle(Paths.parent(path));
            HttpRequestResponse rr = job.send(path);
            Probe p = probe(rr, path);
            Verdict v = o.classify(p, guard == null ? null : guard.probe());
            handle(job, area, path, rr, p, v, o, guard, false);
            if (v.kind().exists) {
                children.put(path, v.kind());
                if (v.kind() == Kind.EXISTS_PROTECTED) {
                    Protected pr = new Protected(path, p, rr);
                    protectedFound.add(pr);
                    childGuards.put(path, pr);
                }
            }
        }
        if (level >= job.s.depth) return;
        List<String> single = new ArrayList<>();
        for (String w : words) if (!w.contains("/")) single.add(w);
        for (Map.Entry<String, Kind> c : children.entrySet()) {
            if (!Paths.parent(c.getKey()).equals(Paths.normalize(dir))) continue;   // recurse into direct children only
            if (c.getValue() == Kind.PUBLIC && Paths.expectedPublic(c.getKey(), "") != null) continue;
            Protected g = childGuards.getOrDefault(c.getKey(), guard);
            mapDir(job, area, c.getKey(), g, single, level + 1, protectedFound);
        }
    }

    private void alternates(Job job, String area, String base, List<Protected> protectedFound) {
        for (Protected pr : new ArrayList<>(protectedFound)) {
            for (String alt : Paths.alternates(base, pr.path())) {
                if (!job.tested.add(alt)) continue;
                Oracle o = job.oracle(Paths.parent(alt));
                HttpRequestResponse rr = job.send(alt);
                Probe p = probe(rr, alt);
                Verdict v = o.classify(p, pr.probe());
                handle(job, area, alt, rr, p, v, o, pr, true);
            }
        }
    }

    /** Records one classified path; raises the enforcement-gap finding when it is confirmed. */
    private void handle(Job job, String area, String path, HttpRequestResponse rr, Probe p, Verdict v, Oracle o,
                        Protected guard, boolean alternate) {
        String detail = (alternate && guard != null ? "alternate route of " + guard.path() + " · " : "") + v.reason();
        boolean finding = false;
        HttpRequestResponse confirm = null;
        if (v.kind() == Kind.PUBLIC && guard != null) {
            String expected = Paths.expectedPublic(path, p.body());
            if (expected != null) {
                detail = "expected public (" + expected + ") · " + detail;
            } else {
                confirm = job.send(path);
                Probe c = probe(confirm, path);
                if (c.is2xx() && Oracle.same(c, p)) {
                    finding = true;
                    detail = (alternate ? "UNPROTECTED ALTERNATE ROUTE: " + guard.path() + " answers " + guard.probe().status()
                            : "UNPROTECTED CHILD: parent " + guard.path() + " answers " + guard.probe().status())
                            + " but this path serves content (" + p.status() + ", confirmed twice) · " + detail;
                } else {
                    detail = "not confirmed on repeat (" + c.status() + ") · " + detail;
                }
            }
        }
        if (v.kind().exists) existing.incrementAndGet();
        if (v.kind().exists || !job.s.onlyExisting) {
            addRow(job, area, path, rr, p, v, detail, finding,
                    evidence(job, rr, alternate ? "Alternate route" : "Probe", o, guard, confirm));
        }
        if (finding) {
            findings.incrementAndGet();
            if (job.s.issues) report(job, path, rr, confirm, guard, o, alternate);
        }
        updateStats();
    }

    private LinkedHashMap<String, HttpRequestResponse> evidence(Job job, HttpRequestResponse rr, String label, Oracle o,
                                                                Protected guard, HttpRequestResponse confirm) {
        LinkedHashMap<String, HttpRequestResponse> m = new LinkedHashMap<>();
        if (rr != null) m.put(label, rr);
        if (confirm != null) m.put("Confirmation", confirm);
        if (guard != null && guard.rr() != null && guard.rr() != rr) m.put("Protected: " + guard.path(), guard.rr());
        if (o != null) {
            int i = 1;
            for (HttpRequestResponse a : job.absentEvidence.getOrDefault(o.dir, List.of())) m.put("Absent sibling " + i++, a);
        }
        if (job.publicRefRr != null) m.put("Public reference", job.publicRefRr);
        return m;
    }

    private void addRow(Job job, String area, String path, HttpRequestResponse rr, Probe p, Verdict v, String detail,
                        boolean finding, LinkedHashMap<String, HttpRequestResponse> msgs) {
        Color color = finding ? ResultsTable.RED
                : v.kind() == Kind.EXISTS_PROTECTED ? ResultsTable.YELLOW
                : v.kind().exists ? ResultsTable.GREEN : null;
        table.add(new Object[]{rowNo.incrementAndGet(), area, path, p.status(), Net.length(rr), v.kind().label,
                v.confidence().name().toLowerCase(Locale.ROOT), detail}, color, msgs);
        if (v.kind().exists) {
            areaTree.put(job.origin, path, v.kind().label, p.status(), finding);
            scheduleTree();
        }
    }

    /** "Classify this path": the oracle verdict for one path, without mapping. Runs on the worker pool. */
    void classifyOne(HttpRequestResponse selected, Settings s) {
        HttpRequest req = selected.request();
        String path = Paths.normalize(req.pathWithoutQuery());
        try {
            if (s.scopeOnly && !req.isInScope()) { log("skipped " + req.url() + " — not in scope."); return; }
            Job job = new Job(req, s);
            HttpRequestResponse rr = Net.ok(selected) && "GET".equalsIgnoreCase(req.method()) ? selected : job.send(path);
            Probe p = probe(rr, path);
            job.loadPublicRef(path);
            Verdict v;
            Oracle o = null;
            if (path.equals("/")) {
                v = new Verdict(Kind.EXISTS_OTHER, Verdict.Confidence.CERTAIN, "site root");
            } else {
                o = job.oracle(Paths.parent(path));
                v = o.classify(p, null);
            }
            if (v.kind().exists) existing.incrementAndGet();
            addRow(job, job.origin + path, path, rr, p, v, "single path · " + v.reason()
                    + (o == null ? "" : " · siblings: " + o.describe()), false, evidence(job, rr, "Probe", o, null, null));
        } catch (StopMapping stop) {
            log("classification of " + path + " ended early: " + stop.getMessage());
        } catch (Throwable t) {
            log("error classifying " + req.url() + ": " + t);
            api.logging().logToError(sw(t));
        } finally {
            updateStats();
            scheduleTree();
        }
    }

    private void report(Job job, String path, HttpRequestResponse rr, HttpRequestResponse confirm, Protected guard,
                        Oracle o, boolean alternate) {
        List<HttpRequestResponse> absent = job.absentEvidence.getOrDefault(o.dir, List.of());
        String child = Issues.code(path);
        String parent = Issues.code(guard.path());
        String detail = (alternate
                ? "The path " + parent + " is protected (it answers <b>" + guard.probe().status() + "</b>), but the alternate route "
                    + child + " (the same resource name under a different route prefix) serves content (status <b>"
                    + Net.status(rr) + "</b>) to the same session."
                : "The path " + parent + " is protected (it answers <b>" + guard.probe().status() + "</b>), but its child "
                    + child + " serves content (status <b>" + Net.status(rr) + "</b>, " + Net.length(rr)
                    + " bytes) to the same session.")
                + "<br><br>ForbiddenMapper compared the answer with " + absent.size() + " random, non-existent sibling paths ("
                + Text.html(o.describe()) + ") and with the site's public home page: the response is neither a not-found "
                + "page nor a catch-all page, and the request was repeated with the same result. No path tricks or header "
                + "mutations were used; this is the ordinary route."
                + (alternate ? "<br><br>Check that this route returns the same data as the protected one; if it does, "
                    + "authorization is enforced on one route but not on the other." : "");
        try {
            api.siteMap().add(Issues.issue(alternate ? ISSUE_ALT : ISSUE_CHILD, detail,
                    "Enforce authorization in the application for every route and every resource below a protected area, "
                            + "ideally with one deny-by-default rule on the area (and on every API prefix that exposes the same "
                            + "data) rather than per-page checks.",
                    "Access control that is applied to a page or prefix but not to everything below it (or to only one of "
                            + "several routes to the same data) exposes protected functionality and data to users who are "
                            + "correctly refused at the parent. Content discovery behind a 401/403 finds such gaps.",
                    rr, alternate ? AuditIssueSeverity.MEDIUM : AuditIssueSeverity.HIGH,
                    alternate ? AuditIssueConfidence.TENTATIVE : AuditIssueConfidence.FIRM,
                    guard.rr(), rr, confirm, absent.isEmpty() ? null : absent.get(0)));
        } catch (Exception e) {
            // Community edition: issues are unavailable; the table still shows the result.
        }
    }

    // ------------------------------------------------------------------ tree

    /** A tree node's label: the path segment it stands for, plus the classification once known. */
    private static final class Item {
        final String seg;
        String text;

        Item(String seg) { this.seg = seg; this.text = seg; }

        @Override public String toString() { return text; }
    }

    private void scheduleTree() {
        if (treePending.compareAndSet(false, true)) Ui.later(() -> { treePending.set(false); rebuildTree(); });
    }

    private void rebuildTree() {
        if (treeModel == null) return;
        DefaultMutableTreeNode root = new DefaultMutableTreeNode("Mapped areas");
        for (AreaTree.Entry e : areaTree.entries()) {
            DefaultMutableTreeNode node = child(root, e.origin());
            for (String seg : Paths.segments(e.path())) node = child(node, seg);
            Item it = (Item) node.getUserObject();
            it.text = (e.path().equals("/") ? "/" : it.seg) + "  " + e.annotation();
        }
        treeModel.setRoot(root);
        for (int i = 0; i < tree.getRowCount() && i < 2000; i++) tree.expandRow(i);
    }

    private static DefaultMutableTreeNode child(DefaultMutableTreeNode parent, String seg) {
        for (int i = 0; i < parent.getChildCount(); i++) {
            DefaultMutableTreeNode c = (DefaultMutableTreeNode) parent.getChildAt(i);
            if (c.getUserObject() instanceof Item it && it.seg.equals(seg)) return c;
        }
        DefaultMutableTreeNode c = new DefaultMutableTreeNode(new Item(seg));
        parent.add(c);
        return c;
    }

    /** Rebuilds the tree from the persisted table rows (results survive a Burp restart). */
    private void rebuildTreeFromRows() {
        try {
            for (ResultsTable.Row r : table.rows()) {
                Kind k = Kind.fromLabel(String.valueOf(r.value(5)));
                if (k == null || !k.exists) continue;
                String area = String.valueOf(r.value(1));
                int s = area.indexOf("://");
                int slash = s < 0 ? -1 : area.indexOf('/', s + 3);
                String origin = slash < 0 ? area : area.substring(0, slash);
                areaTree.put(origin, String.valueOf(r.value(2)), k.label, parseInt(String.valueOf(r.value(3)), -1),
                        String.valueOf(r.value(7)).startsWith("UNPROTECTED"));
            }
        } catch (RuntimeException e) {
            api.logging().logToError("ForbiddenMapper: could not rebuild the tree: " + sw(e));
        }
        rebuildTree();
    }

    /** The tree as text lines (for tests and debugging). */
    List<String> treeLines() {
        return areaTree.lines();
    }

    // ------------------------------------------------------------------ misc

    private void updateStats() {
        if (stats == null) return;
        String t = "Requests: " + probes.get() + " | Existing: " + existing.get() + " | Unprotected: " + findings.get();
        Ui.later(() -> stats.setText(t));
    }

    private void log(String s) { api.logging().logToOutput(NAME + ": " + s); }

    private static String sw(Throwable t) {
        java.io.StringWriter w = new java.io.StringWriter();
        t.printStackTrace(new java.io.PrintWriter(w));
        return w.toString();
    }

    private final class Menu implements ContextMenuItemsProvider {
        @Override
        public List<Component> provideMenuItems(ContextMenuEvent event) {
            List<HttpRequestResponse> sel = new ArrayList<>();
            for (HttpRequestResponse rr : event.selectedRequestResponses()) if (rr != null) sel.add(rr);
            event.messageEditorRequestResponse().ifPresent(m -> sel.add(m.requestResponse()));
            if (sel.isEmpty()) return List.of();
            JMenuItem map = new JMenuItem("ForbiddenMapper: map the area behind this path (" + sel.size() + ")");
            map.addActionListener(e -> {
                Settings s = snapshot();
                for (HttpRequestResponse rr : sel) Workers.run(api, pool, () -> map(rr, s));
            });
            JMenuItem one = new JMenuItem("ForbiddenMapper: classify this path (exists / absent)");
            one.addActionListener(e -> {
                Settings s = snapshot();
                for (HttpRequestResponse rr : sel) Workers.run(api, pool, () -> classifyOne(rr, s));
            });
            return List.of(map, one);
        }
    }
}
