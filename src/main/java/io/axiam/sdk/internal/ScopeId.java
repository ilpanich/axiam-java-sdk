package io.axiam.sdk.internal;

import org.jspecify.annotations.Nullable;

import java.util.UUID;

/**
 * An organization or tenant id a request names, with the session it was taken from. An id of the
 * session goes out only under the credentials of that session (CONTRACT.md &sect;27.4 rule 3).
 *
 * @param id         the id
 * @param generation {@link SessionState#sessionGeneration()} of the session that named it, or
 *                   {@code null} when it came from the handle or the configuration
 */
public record ScopeId(UUID id, @Nullable Long generation) {

    /** The id alone, as it goes into a path. */
    @Override
    public String toString() {
        return id.toString();
    }
}
