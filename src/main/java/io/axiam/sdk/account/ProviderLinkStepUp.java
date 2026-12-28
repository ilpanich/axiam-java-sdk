package io.axiam.sdk.account;

import io.axiam.sdk.Sensitive;

/**
 * The answer to {@code completeProviderLinkStepUp}: the token that takes the password's place, as
 * {@code LinkProof.stepUpToken}.
 *
 * @param stepUpToken   the token, good for one start, native link, unlink or accept
 * @param expiresInSecs seconds until it expires
 */
public record ProviderLinkStepUp(Sensitive stepUpToken, long expiresInSecs) {
}
