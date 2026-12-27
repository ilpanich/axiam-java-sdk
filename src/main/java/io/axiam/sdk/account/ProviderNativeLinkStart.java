package io.axiam.sdk.account;

import io.axiam.sdk.Sensitive;

/**
 * The answer to {@code startNativeProviderLink} (CONTRACT.md &sect;38, row 3).
 *
 * @param state         send it back with the ID token
 * @param nonce         send it back with the ID token; it is not for the provider
 * @param nonceSha256   give this one to the provider's SDK
 * @param expiresInSecs seconds until the link attempt expires
 */
public record ProviderNativeLinkStart(String state, Sensitive nonce, String nonceSha256,
                                      long expiresInSecs) {
}
