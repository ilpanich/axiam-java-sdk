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
 * @param managed       a provider manages the accounts it signs in: the account changes none of
 *                      its links itself, and those calls are refused with reason code
 *                      {@code managed_by_provider}. Only an administrator can change them (an
 *                      invitation still works). {@code false} from a server that does not send it
 */
public record MyProviderLinks(List<LinkedProvider> links, List<LinkableProvider> providers,
                              @Nullable String stepUp, @Nullable String firstPassword,
                              boolean managed) {

    /**
     * The members a server older than AXIAM 1.8.0 answers.
     *
     * @param links     the caller's links
     * @param providers the providers that could be linked
     */
    public MyProviderLinks(List<LinkedProvider> links, List<LinkableProvider> providers) {
        this(links, providers, null, null, false);
    }
}
