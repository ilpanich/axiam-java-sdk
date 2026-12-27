package io.axiam.sdk.account;

import org.jspecify.annotations.Nullable;

import java.util.UUID;

/**
 * Who the link offer of a refused sign-in would link, as the provider reported it (CONTRACT.md
 * &sect;38.3).
 *
 * <p>Show the person both {@code externalName} (when present) and {@code externalAccount}: the
 * account's address is that of the existing account too, so alone it does not show whose provider
 * account this is. An offer does not mean that the account has a password.
 *
 * @param providerName       the provider's display name
 * @param providerKind       the provider's kind
 * @param federationConfigId the provider
 * @param externalAccount    the account at the provider
 * @param externalName       the provider's name for the person, or {@code null}
 * @param email              the address, to fill in on the sign-in page
 * @param orgSlug            the organization to sign in to
 * @param tenantSlug         the tenant, or {@code null} for the organization's own scope
 * @param expiresInSecs      seconds until the offer expires
 */
public record ProviderLinkOffer(String providerName, String providerKind,
                                @Nullable UUID federationConfigId, String externalAccount,
                                @Nullable String externalName, String email, String orgSlug,
                                @Nullable String tenantSlug, long expiresInSecs) {
}
