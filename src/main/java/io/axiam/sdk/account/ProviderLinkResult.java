package io.axiam.sdk.account;

/**
 * A completed provider link (CONTRACT.md &sect;38.1 rules 3 and 13).
 *
 * <p>{@code alreadyLinked == true} is a success, not an error: the identity was already linked
 * to this account and nothing changed. Show {@code link().externalAccount()} to the person.
 *
 * @param link          the link
 * @param alreadyLinked whether the identity was linked to this account before this call
 */
public record ProviderLinkResult(LinkedProvider link, boolean alreadyLinked) {
}
