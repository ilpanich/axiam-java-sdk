package io.axiam.sdk.internal;

/**
 * Request tag: the §9 reactive-refresh guard must not re-send this request after a {@code 401}.
 *
 * <p>Set on every request that carries a {@code current_password} (CONTRACT.md §5.2 rule 4,
 * §38.1 rule 12): a {@code 401} there is a wrong password, which a refresh does not cure and
 * which counts toward lockout, so a silent second attempt would double the count.
 */
public record NoReplayTag() {
}
