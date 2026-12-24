package io.axiam.sdk.internal;

/**
 * Tags a request with the session it was first sent under, so its {@code 401} is never refreshed
 * or replayed under a later one (CONTRACT.md &sect;9 rule 8).
 *
 * @param generation {@link SessionState#sessionGeneration()} at the first send
 */
public record SessionTag(long generation) {
}
