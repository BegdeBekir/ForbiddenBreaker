package io.github.begdebekir.burp.forbiddenmapper;

/**
 * The oracle's answer for one path.
 *
 * @param kind       exists-protected / public / not-found / ...
 * @param confidence how sure the oracle is (depends on how consistent the absent baseline was)
 * @param reason     one human-readable sentence explaining the decision (shown in the results table)
 */
public record Verdict(Kind kind, Confidence confidence, String reason) {

    public enum Confidence {
        /** The status differs from every absent sibling, and the absent siblings agree with each other. */
        CERTAIN,
        /** Same status as the absent siblings, but a clearly different body. */
        FIRM,
        /** The absent baseline was inconsistent or missing, or the decision relies on a weak signal. */
        TENTATIVE
    }
}
