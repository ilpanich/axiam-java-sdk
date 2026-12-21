package io.axiam.sdk.account;

import java.util.List;

/**
 * The answer to {@code listMyProviderLinks} (CONTRACT.md &sect;38).
 *
 * @param links     the provider identities already linked to the account
 * @param providers the providers the account could link
 */
public record MyProviderLinks(List<LinkedProvider> links, List<LinkableProvider> providers) {
}
