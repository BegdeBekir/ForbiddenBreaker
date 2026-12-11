package io.github.begdebekir.burp.forbiddenmapper;

import io.github.begdebekir.burp.common.Similarity;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * The exists-vs-absent oracle for one directory.
 *
 * <p>It is built from the answers to several random, definitely-absent siblings in the directory (the absent
 * baseline) and one definitely-present public page (the site root). A probed path that answers like the absent
 * siblings does not exist (or cannot be told apart); one that answers differently exists, and its status tells
 * whether it is protected or served. Response bodies are compared with {@link Similarity} after the probed name is
 * removed, so error pages that echo the requested path still match.</p>
 */
public final class Oracle {
    /** Bodies at least this similar are "the same page". */
    public static final double SAME = 0.90;
    /** A 2xx answer in a catch-all area must be at most this similar to the catch-all page to count as real content. */
    public static final double CLEARLY_DIFFERENT = 0.75;

    private static final String[] DENIAL = {
            "access denied", "forbidden", "not authorized", "not authorised", "unauthorized", "unauthorised",
            "permission denied", "you do not have permission", "insufficient privileges", "login required",
            "please log in", "please sign in", "authentication required"};

    public final String dir;
    public final List<Probe> absent;
    public final Probe publicRef;
    /** The absent siblings agree with each other (same status and page). */
    public final boolean consistent;

    public Oracle(String dir, List<Probe> absent, Probe publicRef) {
        this.dir = Paths.normalize(dir);
        List<Probe> ok = new ArrayList<>();
        for (Probe p : absent) if (p != null && p.ok()) ok.add(p);
        this.absent = List.copyOf(ok);
        this.publicRef = publicRef;
        boolean c = this.absent.size() >= 2;
        for (int i = 0; c && i < this.absent.size(); i++)
            for (int j = i + 1; c && j < this.absent.size(); j++)
                if (!same(this.absent.get(i), this.absent.get(j))) c = false;
        this.consistent = c;
    }

    /** All absent siblings answer 2xx: any path "exists" by status alone (SPA shell, soft 404). */
    public boolean catchAll() {
        return !absent.isEmpty() && absent.stream().allMatch(Probe::is2xx);
    }

    /** All absent siblings answer 401/403: existence cannot be told by status. */
    public boolean blanketBlock() {
        return !absent.isEmpty() && absent.stream().allMatch(Probe::isBlocked);
    }

    public Set<Integer> absentStatuses() {
        Set<Integer> s = new LinkedHashSet<>();
        for (Probe p : absent) s.add(p.status());
        return s;
    }

    /** Short description of the baseline, for the table and reports. */
    public String describe() {
        if (absent.isEmpty()) return "no absent baseline (no response)";
        String st = absentStatuses().toString().replace("[", "").replace("]", "");
        String what = catchAll() ? "catch-all: random paths answer " + st
                : blanketBlock() ? "blanket block: random paths answer " + st
                : "random paths answer " + st;
        return what + (consistent ? "" : " (inconsistent)");
    }

    /** Classify a probe. {@code parentBlock} is the protected parent's own response (may be null). */
    public Verdict classify(Probe p, Probe parentBlock) {
        if (p == null || !p.ok()) return new Verdict(Kind.UNDETERMINED, Verdict.Confidence.TENTATIVE, "no response");
        if (absent.isEmpty()) return byStatusOnly(p);

        Probe match = null;
        for (Probe a : absent) if (same(p, a)) { match = a; break; }
        if (match != null) {
            if (match.is2xx())
                return new Verdict(Kind.SOFT_404, consistent ? Verdict.Confidence.FIRM : Verdict.Confidence.TENTATIVE,
                        "answers like random absent paths (" + match.status() + ", same page): catch-all route / soft 404");
            if (match.isNotFound())
                return new Verdict(Kind.NOT_FOUND, consistent ? Verdict.Confidence.CERTAIN : Verdict.Confidence.FIRM,
                        "same response as random absent siblings (" + match.status() + ")");
            return new Verdict(Kind.UNDETERMINED, Verdict.Confidence.TENTATIVE,
                    "indistinguishable from random absent siblings (they also answer " + match.status()
                            + "): existence cannot be told");
        }

        if (p.isNotFound())
            return new Verdict(Kind.NOT_FOUND, Verdict.Confidence.TENTATIVE,
                    p.status() + " (differs from the absent baseline, but a not-found status)");

        Verdict.Confidence c = !consistent ? Verdict.Confidence.TENTATIVE
                : absentStatuses().contains(p.status()) ? Verdict.Confidence.FIRM : Verdict.Confidence.CERTAIN;
        String vs = "absent siblings answer " + absentStatuses().toString().replace("[", "").replace("]", "");

        if (p.isBlocked())
            return new Verdict(Kind.EXISTS_PROTECTED, c, "answers " + p.status() + " while " + vs);
        if (p.is3xx()) {
            if (Paths.isLoginLocation(p.location()))
                return new Verdict(Kind.EXISTS_PROTECTED, c, "redirects to a login page while " + vs);
            return new Verdict(Kind.EXISTS_OTHER, c, "redirects (" + p.status() + ") while " + vs);
        }
        if (p.is2xx()) {
            double toAbsent = 0;
            for (Probe a : absent) if (a.is2xx()) toAbsent = Math.max(toAbsent, score(p, a));
            if (toAbsent >= CLEARLY_DIFFERENT)
                return new Verdict(Kind.SOFT_404, Verdict.Confidence.TENTATIVE,
                        "2xx page close to the catch-all page random paths get (similarity " + pct(toAbsent) + ")");
            if (publicRef != null && publicRef.is2xx() && !Paths.normalize(publicRef.path()).equals(Paths.normalize(p.path()))
                    && score(p, publicRef) >= SAME)
                return new Verdict(Kind.SOFT_404, Verdict.Confidence.FIRM,
                        "same page as the site's public home page: catch-all route");
            if (softDeny(p, parentBlock))
                return new Verdict(Kind.EXISTS_PROTECTED, c, "answers " + p.status() + " with an access-denied page while " + vs);
            return new Verdict(Kind.PUBLIC, c, "serves content (" + p.status() + ") while " + vs);
        }
        return new Verdict(Kind.EXISTS_OTHER, c, "answers " + p.status() + " while " + vs);
    }

    private static Verdict byStatusOnly(Probe p) {
        Kind k = p.isBlocked() ? Kind.EXISTS_PROTECTED : p.isNotFound() ? Kind.NOT_FOUND
                : p.is2xx() ? Kind.PUBLIC : Kind.EXISTS_OTHER;
        return new Verdict(k, Verdict.Confidence.TENTATIVE, "status " + p.status() + " only (no absent baseline)");
    }

    /** A 2xx response whose body is an access-denied message (some apps never use 401/403). */
    public static boolean softDeny(Probe p, Probe parentBlock) {
        String b = p.body().toLowerCase(Locale.ROOT);
        boolean phrase = false;
        for (String d : DENIAL) if (b.contains(d)) { phrase = true; break; }
        if (!phrase) return false;
        if (parentBlock != null && parentBlock.ok() && score(p, parentBlock) >= 0.6) return true;
        return p.length() < 2000;
    }

    /** Same status, same redirect shape and the same page (the probed name removed from both). */
    public static boolean same(Probe a, Probe b) {
        if (a.status() != b.status()) return false;
        if (!locationShape(a).equals(locationShape(b))) return false;
        return score(a, b) >= SAME;
    }

    static double score(Probe a, Probe b) {
        return Similarity.score(norm(a.body(), a.name()), norm(b.body(), b.name()));
    }

    /** Removes the probed name (often echoed in error pages) so siblings compare equal. */
    static String norm(String body, String name) {
        if (body == null) return "";
        if (name == null || name.isEmpty()) return body;
        return Pattern.compile("(?<![A-Za-z0-9])" + Pattern.quote(name) + "(?![A-Za-z0-9])", Pattern.CASE_INSENSITIVE)
                .matcher(body).replaceAll("NAME");
    }

    static String locationShape(Probe p) {
        if (p.location() == null) return "";
        String l = p.location();
        int q = l.indexOf('?');
        String path = q < 0 ? l : l.substring(0, q);
        return norm(path, p.name()).toLowerCase(Locale.ROOT) + (q < 0 ? "" : "?");
    }

    private static String pct(double d) {
        return Math.round(d * 100) + "%";
    }
}
