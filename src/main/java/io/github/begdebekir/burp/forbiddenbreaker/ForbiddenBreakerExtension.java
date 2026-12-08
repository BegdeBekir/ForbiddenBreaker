package io.github.begdebekir.burp.forbiddenbreaker;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.Http;
import burp.api.montoya.http.handler.HttpHandler;
import burp.api.montoya.http.handler.HttpRequestToBeSent;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.handler.RequestToBeSentAction;
import burp.api.montoya.http.handler.ResponseReceivedAction;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.scanner.AuditResult;
import burp.api.montoya.scanner.ConsolidationAction;
import burp.api.montoya.scanner.audit.insertionpoint.AuditInsertionPoint;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import burp.api.montoya.scanner.scancheck.ActiveScanCheck;
import burp.api.montoya.scanner.scancheck.ScanCheckType;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import io.github.begdebekir.burp.common.Issues;
import io.github.begdebekir.burp.common.Net;
import io.github.begdebekir.burp.common.ResultsTable;
import io.github.begdebekir.burp.common.Text;
import io.github.begdebekir.burp.common.Ui;
import io.github.begdebekir.burp.common.Workers;

import javax.swing.*;
import java.awt.*;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.atomic.AtomicInteger;

/** ForbiddenBreaker — 401/403 bypass via path, header and method mutations. */
public class ForbiddenBreakerExtension implements BurpExtension {
    static final String NAME = "ForbiddenBreaker";
    static final String BG = "Access restrictions are often enforced by a reverse proxy, WAF or framework route matcher. Differences in how each layer "
            + "normalises paths, trusts forwarding headers or handles HTTP methods can let a request reach a protected resource.";

    private MontoyaApi api;
    private ExecutorService pool;
    private ResultsTable table;
    private JCheckBox auto;
    private JCheckBox onlyHits;
    private JSpinner delay;
    private final Set<String> autoSeen = ConcurrentHashMap.newKeySet();
    private final AtomicInteger n = new AtomicInteger();

    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        api.extension().setName(NAME);
        pool = Workers.pool(api, "forbidden", 4);
        SwingUtilities.invokeLater(() -> {
            JComponent ui = buildUi();
            Ui.themed(api, ui);
            api.userInterface().registerSuiteTab(NAME, ui);
        });
        api.userInterface().registerContextMenuItemsProvider(new Menu());
        api.scanner().registerActiveScanCheck(new Active(), ScanCheckType.PER_REQUEST);
        api.http().registerHttpHandler(new AutoHandler());
        api.logging().logToOutput(NAME + " loaded — right-click a 401/403 request → ForbiddenBreaker.");
    }

    private JComponent buildUi() {
        auto = new JCheckBox("Auto-test in-scope 401/403 responses seen in Proxy", Ui.prefBool(api, "fb.auto", false));
        auto.addActionListener(e -> Ui.savePrefBool(api, "fb.auto", auto.isSelected()));
        onlyHits = new JCheckBox("Show only interesting results", Ui.prefBool(api, "fb.hits", false));
        onlyHits.addActionListener(e -> Ui.savePrefBool(api, "fb.hits", onlyHits.isSelected()));
        delay = new JSpinner(new SpinnerNumberModel(0, 0, 5000, 50));
        table = new ResultsTable(api,
                new String[]{"#", "Target", "Technique", "Kind", "Method", "Path", "Status", "Length", "Result"},
                new Class<?>[]{Integer.class, String.class, String.class, String.class, String.class, String.class, Integer.class, Integer.class, String.class});
        table.persistIn("table");
        table.setColumnWidths(40, 260, 220, 60, 60, 280, 55, 65, 80);
        JPanel root = new JPanel(new BorderLayout());
        JPanel top = new JPanel(new BorderLayout());
        top.add(Ui.header("ForbiddenBreaker — 401/403 bypass",
                "Right-click any request → <b>Try 401/403 bypasses</b>. ~" + Bypasses.generate("GET", "/a/b").size()
                        + " path, header and method mutations; <b>BYPASS</b> rows returned 2xx where the original was blocked."), BorderLayout.NORTH);
        top.add(Ui.row(auto, onlyHits, new JLabel("Delay between requests (ms):"), delay), BorderLayout.SOUTH);
        root.add(top, BorderLayout.NORTH);
        root.add(table, BorderLayout.CENTER);
        return root;
    }

    static HttpRequest build(HttpRequest base, Bypasses.Mutation m) {
        HttpRequest r = base.withPath(m.path());
        if (!m.method().equalsIgnoreCase(base.method())) {
            r = r.withMethod(m.method());
            if (m.method().equals("HEAD") || m.method().equals("GET")) r = r.withBody("");
        }
        for (String[] h : m.headers()) {
            String v = h[1].replace("{origin}", Net.origin(base));
            r = Net.setHeader(r, h[0], v);
        }
        return r;
    }

    /** Runs every mutation; returns the bypass hits. */
    List<HttpRequestResponse> run(HttpRequestResponse original, Http http, boolean toTable) {
        HttpRequest req = original.request();
        HttpRequestResponse base = Net.ok(original) ? original : Net.send(http, req);
        if (base == null) return List.of();
        int bs = Net.status(base);
        int bl = Net.length(base);
        List<HttpRequestResponse> hits = new ArrayList<>();
        String target = req.method() + " " + Text.truncate(req.url(), 120);
        int wait = delay == null ? 0 : (Integer) delay.getValue();
        List<HttpRequestResponse> decoys = decoys(req, http);
        for (Bypasses.Mutation m : Bypasses.generate(req.method(), req.path())) {
            HttpRequestResponse rr = Net.send(http, build(req, m));
            int s = Net.status(rr);
            int l = Net.length(rr);
            String res = Bypasses.classify(bs, bl, s, l);
            if (res.equals("BYPASS") && catchAll(rr, decoys)) res = "catch-all";
            if (res.equals("BYPASS")) hits.add(rr);
            boolean interesting = res.equals("BYPASS") || res.equals("redirect") || res.equals("different");
            if (toTable && table != null && (interesting || !onlyHits.isSelected())) {
                LinkedHashMap<String, HttpRequestResponse> msgs = new LinkedHashMap<>();
                msgs.put("Original", base);
                if (rr != null) msgs.put("Mutation", rr);
                table.add(new Object[]{n.incrementAndGet(), target, m.label(), m.kind().name(), m.method(), Text.truncate(m.path(), 120), s, l, res},
                        res.equals("BYPASS") ? ResultsTable.RED : res.equals("redirect") || res.equals("different") ? ResultsTable.YELLOW : null, msgs);
            }
            if (wait > 0) Workers.sleep(wait);
        }
        return hits;
    }

    /**
     * Requests for paths that cannot exist (a random sibling and a random suffix of the blocked path). Applications with a
     * catch-all route (single-page apps, soft 404 pages, default virtual hosts) answer them with 200 too; a "bypass" that
     * returns the same page is not one.
     */
    List<HttpRequestResponse> decoys(HttpRequest req, Http http) {
        String path = req.pathWithoutQuery();
        String dir = path.endsWith("/") ? path : path.substring(0, path.lastIndexOf('/') + 1);
        String tok = "fb" + Text.rand(10).toLowerCase();
        List<HttpRequestResponse> out = new ArrayList<>();
        for (String p : new String[]{dir + tok, path + tok, path.replaceAll("/+$", "") + "/" + tok}) {
            HttpRequestResponse rr = Net.send(http, req.withPath(p));
            if (rr != null) out.add(rr);
        }
        return out;
    }

    static boolean catchAll(HttpRequestResponse hit, List<HttpRequestResponse> decoys) {
        for (HttpRequestResponse d : decoys) {
            if (Net.status(d) == Net.status(hit) && io.github.begdebekir.burp.common.Similarity.score(Net.body(d), Net.body(hit)) >= 0.9) return true;
        }
        return false;
    }

    AuditIssue issue(HttpRequestResponse base, List<HttpRequestResponse> hits) {
        List<String> items = new ArrayList<>();
        for (HttpRequestResponse h : hits) {
            items.add(Issues.code(h.request().method() + " " + h.request().path()) + " → " + h.response().statusCode());
        }
        List<HttpRequestResponse> ev = new ArrayList<>();
        ev.add(base);
        ev.addAll(hits.subList(0, Math.min(5, hits.size())));
        return Issues.issue("Access control bypass (401/403 → 2xx)",
                "The original request returned <b>" + base.response().statusCode() + "</b>, but these mutations returned a success status:"
                        + Issues.ul(items) + "Requests for random, non-existent paths next to the blocked one were also sent and their responses differ from these, "
                        + "so the 2xx responses are not a catch-all page. Verify that they contain the protected content.",
                "Enforce authorization in the application itself, after path normalisation. Do not trust client-supplied "
                        + "X-Original-URL / X-Forwarded-For style headers, and apply the same rules to every HTTP method.",
                BG, base, AuditIssueSeverity.HIGH, AuditIssueConfidence.FIRM, ev.toArray(new HttpRequestResponse[0]));
    }

    private final class Active implements ActiveScanCheck {
        @Override public String checkName() { return "ForbiddenBreaker"; }

        @Override
        public AuditResult doCheck(HttpRequestResponse base, AuditInsertionPoint ip, Http http) {
            if (!Net.ok(base)) return AuditResult.auditResult();
            int s = base.response().statusCode();
            if (s != 401 && s != 403) return AuditResult.auditResult();
            List<HttpRequestResponse> hits = run(base, http, false);
            return hits.isEmpty() ? AuditResult.auditResult() : AuditResult.auditResult(issue(base, hits));
        }

        @Override
        public ConsolidationAction consolidateIssues(AuditIssue a, AuditIssue b) {
            return Issues.consolidate(a, b);
        }
    }

    private void launch(HttpRequestResponse rr) {
        Workers.run(api, pool, () -> {
            HttpRequestResponse base = Net.ok(rr) ? rr : Net.send(api, rr.request());
            if (base == null) return;
            List<HttpRequestResponse> hits = run(base, api.http(), true);
            if (!hits.isEmpty()) {
                try {
                    api.siteMap().add(issue(base, hits));
                } catch (Exception ignored) {
                    // Community edition
                }
            }
        });
    }

    private final class Menu implements ContextMenuItemsProvider {
        @Override
        public List<Component> provideMenuItems(ContextMenuEvent event) {
            List<HttpRequestResponse> sel = new ArrayList<>(event.selectedRequestResponses());
            event.messageEditorRequestResponse().ifPresent(m -> sel.add(m.requestResponse()));
            if (sel.isEmpty()) return List.of();
            JMenuItem item = new JMenuItem("ForbiddenBreaker: try 401/403 bypasses (" + sel.size() + ")");
            item.addActionListener(e -> sel.forEach(ForbiddenBreakerExtension.this::launch));
            return List.of(item);
        }
    }

    private final class AutoHandler implements HttpHandler {
        @Override
        public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent r) {
            return RequestToBeSentAction.continueWith(r);
        }

        @Override
        public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived resp) {
            if (auto != null && auto.isSelected() && resp.toolSource().isFromTool(ToolType.PROXY)
                    && (resp.statusCode() == 401 || resp.statusCode() == 403)) {
                HttpRequest req = resp.initiatingRequest();
                if (req.isInScope() && autoSeen.add(req.method() + " " + Net.origin(req) + req.pathWithoutQuery())) {
                    launch(HttpRequestResponse.httpRequestResponse(req, resp));
                }
            }
            return ResponseReceivedAction.continueWith(resp);
        }
    }
}
