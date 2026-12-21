package io.axiam.sdk.account;

/**
 * The answer to {@code startProviderLink} (CONTRACT.md &sect;38.1 rule 11).
 *
 * <p>The application sends the browser to {@code authorizeUrl}; the SDK does not open it. The
 * server also set the browser-binding cookie on the SDK's cookie jar, which
 * {@code completeProviderLink} sends back.
 *
 * @param authorizeUrl the provider URL to send the browser to (not secret)
 * @param state        the single-use state to pass to {@code completeProviderLink}
 * @param expiresInSecs how long the state lasts
 */
public record ProviderLinkStart(String authorizeUrl, String state, long expiresInSecs) {
}
