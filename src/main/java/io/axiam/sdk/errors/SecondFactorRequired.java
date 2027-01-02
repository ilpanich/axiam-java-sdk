package io.axiam.sdk.errors;

/**
 * A change on the caller's own account needs proof of a second factor: {@code 403} with
 * {@code error} {@code step_up_required} and {@code reason_code} {@code second_factor}
 * (CONTRACT.md &sect;2, contract 1.77).
 *
 * <p>The sign-in is as good as before. Ask the person for the factor and repeat the operation with
 * a {@link io.axiam.sdk.SecondFactorProof} <em>and</em> the first proof: the refusal came before
 * either was checked or spent.
 */
public class SecondFactorRequired extends AuthzError {

    /**
     * Creates the error.
     *
     * @param message what was refused
     */
    public SecondFactorRequired(String message) {
        super(message);
    }
}
