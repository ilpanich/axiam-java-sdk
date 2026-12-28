package io.axiam.sdk.internal;

/**
 * Tags a request that carries its own credentials, taken from a session that is already gone: the
 * interceptors attach nothing, refresh nothing and store nothing for it.
 *
 * <p>Internal plumbing; public only because the callers live in other packages.
 */
public record Detached() {
}
