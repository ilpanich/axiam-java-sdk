package io.axiam.sdk.account;

import org.jspecify.annotations.Nullable;

import java.util.UUID;

/**
 * One provider identity linked to the signed-in account (CONTRACT.md &sect;38).
 *
 * <p>{@code externalAccount} is what the provider reported (an email, or its subject masked to
 * the last four characters); show it to the person before calling a link done (&sect;38.1 rule 3).
 * {@code providerKind} is an open value: an unknown one is carried verbatim.
 *
 * @param id                 the link's id (for {@code unlinkProvider})
 * @param federationConfigId the provider configuration the link belongs to
 * @param providerName       the provider's display name
 * @param providerKind       the provider kind, verbatim
 * @param externalAccount    the provider-side account, as the server renders it
 * @param externalEmail      the provider's email, when it reported one
 * @param createdAt          when the link was made, as the server wrote it
 * @param canStepUp          whether a new sign-in at this provider can confirm a change
 *                           (contract 1.75); {@code null} from an older server means unknown
 */
public record LinkedProvider(UUID id, UUID federationConfigId, String providerName,
                             String providerKind, String externalAccount,
                             @Nullable String externalEmail, String createdAt,
                             @Nullable Boolean canStepUp) {

    /**
     * The members a server older than contract 1.75 answers.
     *
     * @param id                 the link's id
     * @param federationConfigId the provider
     * @param providerName       the provider's display name
     * @param providerKind       the provider's kind
     * @param externalAccount    the linked provider account
     * @param externalEmail      the email the provider reported, or {@code null}
     * @param createdAt          when the link was made
     */
    public LinkedProvider(UUID id, UUID federationConfigId, String providerName,
                          String providerKind, String externalAccount,
                          @Nullable String externalEmail, String createdAt) {
        this(id, federationConfigId, providerName, providerKind, externalAccount, externalEmail,
                createdAt, null);
    }
}
