package io.axiam.sdk;

import java.util.Objects;

/**
 * What confirms a change to the account's provider links (CONTRACT.md &sect;38, contract 1.75): the
 * current password, or the step-up token of {@code completeProviderLinkStepUp}. It holds exactly
 * one of the two, and shows neither.
 */
public final class LinkProof {

    private final String member;
    private final Sensitive value;

    private LinkProof(String member, Sensitive value) {
        this.member = member;
        this.value = Objects.requireNonNull(value, "value");
    }

    /**
     * The caller's current password, sent as {@code current_password}.
     *
     * @param password the password
     * @return the proof
     */
    public static LinkProof password(Sensitive password) {
        return new LinkProof("current_password", password);
    }

    /**
     * The token of a step-up at a provider, sent as {@code step_up_token}.
     *
     * @param token the token
     * @return the proof
     */
    public static LinkProof stepUpToken(Sensitive token) {
        return new LinkProof("step_up_token", token);
    }

    String member() {
        return member;
    }

    Sensitive value() {
        return value;
    }

    @Override
    public String toString() {
        return "LinkProof[SENSITIVE]";
    }
}
