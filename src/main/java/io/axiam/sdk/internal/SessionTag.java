package io.axiam.sdk.internal;

/**
 * Tags a request with the session it was made under, so its {@code 401} is never refreshed or
 * replayed under a later one and its cookies are never stored over a later one (CONTRACT.md
 * &sect;9 rule 8).
 *
 * @param generation {@link SessionState#sessionGeneration()} when the request was made
 * @param required   whether the request must not be sent at all once that session is gone: a
 *                   replay, every request of an operation of several, and a request that names
 *                   an id taken from that session
 */
public record SessionTag(long generation, boolean required) {

    /**
     * A tag for an ordinary first send.
     *
     * @param generation {@link SessionState#sessionGeneration()} at the first send
     */
    public SessionTag(long generation) {
        this(generation, false);
    }
}
