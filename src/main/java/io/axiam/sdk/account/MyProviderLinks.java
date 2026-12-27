package io.axiam.sdk.account;

import org.jspecify.annotations.Nullable;

import java.util.List;

/**
 * The answer to {@code listMyProviderLinks} (CONTRACT.md &sect;38).
 *
 * @param links     the provider identities already linked to the account
 * @param providers the providers the account could link
 * @param stepUp        how the account confirms a change (contract 1.75): {@code password},
 *                      {@code provider}, {@code unavailable} or a method added later;
 *                      {@code null} from an older server
 * @param firstPassword with {@code unavailable}: how the account can get a password
 *                      ({@code reset_mail}, {@code verify_email_first}, {@code administrator} or a
 *                      route added later)
 */
public record MyProviderLinks(List<LinkedProvider> links, List<LinkableProvider> providers,
                              @Nullable String stepUp, @Nullable String firstPassword) {

    /**
     * The members a server older than contract 1.75 answers.
     *
     * @param links     the caller's links
     * @param providers the providers that could be linked
     */
    public MyProviderLinks(List<LinkedProvider> links, List<LinkableProvider> providers) {
        this(links, providers, null, null);
    }
}
