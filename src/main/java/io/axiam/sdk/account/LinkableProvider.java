package io.axiam.sdk.account;

import java.util.UUID;

/**
 * A provider the signed-in account could link (CONTRACT.md &sect;38).
 *
 * <p>{@code protocol} and {@code providerKind} are open values: an unknown one is carried
 * verbatim, never refused.
 *
 * @param id                      the provider configuration id
 * @param providerName            the provider's display name
 * @param providerKind            the provider kind, verbatim
 * @param protocol                the protocol, verbatim
 * @param linkableInBrowser       whether the browser link flow can link it
 * @param linkableWithNativeToken whether a native ID-token link can link it
 */
public record LinkableProvider(UUID id, String providerName, String providerKind, String protocol,
                               boolean linkableInBrowser, boolean linkableWithNativeToken) {
}
