package io.github.begdebekir.burp.forbiddenmapper;

/**
 * The parts of one response the oracle looks at: status, body, content type and redirect target. A plain value, so
 * the classification logic is testable offline and no {@code HttpRequestResponse} has to be kept in memory.
 *
 * @param path     the request path (without query) that produced the response
 * @param status   the status code, or -1 when there was no response
 * @param body     the response body (may be empty)
 * @param contentType the Content-Type header, or null
 * @param location the Location header, or null
 */
public record Probe(String path, int status, String body, String contentType, String location) {

    public Probe {
        if (body == null) body = "";
    }

    public static Probe none(String path) {
        return new Probe(path, -1, "", null, null);
    }

    public boolean ok() {
        return status > 0;
    }

    public int length() {
        return body.length();
    }

    public boolean is2xx() {
        return status >= 200 && status < 300;
    }

    public boolean is3xx() {
        return status >= 300 && status < 400;
    }

    public boolean isBlocked() {
        return status == 401 || status == 403;
    }

    public boolean isNotFound() {
        return status == 404 || status == 410;
    }

    /** The last path segment: the part that differs between siblings and is often reflected in error pages. */
    public String name() {
        return Paths.name(path);
    }
}
