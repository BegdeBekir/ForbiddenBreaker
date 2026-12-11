package io.github.begdebekir.burp.forbiddenmapper;

/** What the exists-vs-absent oracle concluded about one path. */
public enum Kind {
    /** The path exists and the server refuses access (401/403, a redirect to login, or a 200 access-denied page). */
    EXISTS_PROTECTED("EXISTS-PROTECTED", true),
    /** The path exists and its content is served without the protection its area has. */
    PUBLIC("PUBLIC", true),
    /** The path exists, but the answer is neither protected nor content (e.g. 405, 500, a directory redirect). */
    EXISTS_OTHER("EXISTS", true),
    /** The path answers like a random, definitely-absent sibling that returns 404/410. */
    NOT_FOUND("NOT-FOUND", false),
    /** The path answers like a random absent sibling that returns 2xx: a catch-all route / soft 404 (e.g. an SPA shell). */
    SOFT_404("SOFT-404", false),
    /** The area answers every path the same way (e.g. a blanket 403), or there was no response: existence cannot be told. */
    UNDETERMINED("UNDETERMINED", false);

    public final String label;
    /** True when the oracle concluded that the path exists. */
    public final boolean exists;

    Kind(String label, boolean exists) {
        this.label = label;
        this.exists = exists;
    }

    public static Kind fromLabel(String s) {
        for (Kind k : values()) if (k.label.equals(s)) return k;
        return null;
    }
}
