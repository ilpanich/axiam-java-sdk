package io.axiam.sdk.errors;

import io.axiam.sdk.Sensitive;
import org.jspecify.annotations.Nullable;

/**
 * Authorization failure: the caller is authenticated but lacks permission
 * for the requested operation (CONTRACT.md &sect;2). Unchecked (D-03).
 *
 * <p>{@link #action} and {@link #resourceId} are populated when available
 * from the response body (CONTRACT.md &sect;2 "Error Construction Rules");
 * both may be {@code null} when the server did not report them.
 *
 * <p>Messages are English-only, no i18n (D-29).
 *
 * <p>Not {@code final}: CONTRACT.md &sect;27.4 rule 7 adds a <em>classification
 * inside</em> this type rather than beside it, because a management surface
 * produces refusals &sect;2 never had to describe — &sect;2 has no 404 row at all,
 * since nothing before &sect;27 could return one. {@link NotFoundError} and
 * {@link ConflictError} extend this class so that every
 * {@code catch (AuthzError e)} written before &sect;27 keeps working, and a
 * caller who needs the distinction catches the narrower type first.
 */
public class AuthzError extends RuntimeException {

    /** The denied action, or {@code null} if the server did not report one. */
    private final @Nullable String action;
    /** The denied resource's identifier, or {@code null} if the server did not report one. */
    private final @Nullable String resourceId;

    /** The refused answer's {@code error} member. */
    private @Nullable String errorCode;
    /** The refused answer's {@code reason_code} member. */
    private @Nullable String bodyReasonCode;
    /** The refused answer's {@code message} member. */
    private @Nullable String serverMessage;
    /** The link offer of a refused sign-in through a provider. */
    private transient @Nullable Sensitive linkOffer;

    /**
     * Creates an {@code AuthzError} with no known action/resource (the server
     * did not report them).
     *
     * @param message a human-readable description of the denial
     */
    public AuthzError(String message) {
        this(message, null, null);
    }

    /**
     * Creates an {@code AuthzError} with the action/resource reported by the
     * server's 403/409 body (CONTRACT.md &sect;2 "Error Construction Rules").
     *
     * @param message    a human-readable description of the denial
     * @param action     the denied action, or {@code null} if not reported
     * @param resourceId the denied resource's identifier, or {@code null} if
     *                   not reported (e.g. a non-resource-scoped denial)
     */
    public AuthzError(String message, @Nullable String action, @Nullable String resourceId) {
        super(message);
        this.action = action;
        this.resourceId = resourceId;
    }

    /** Returns the denied action.
     *
     * @return the denied action, or {@code null} if the server did not report one */
    public @Nullable String action() {
        return action;
    }

    /** Returns the denied resource's identifier.
     *
     * @return the denied resource's identifier, or {@code null} if the server did
     *         not report one (e.g. a non-resource-scoped denial) */
    public @Nullable String resourceId() {
        return resourceId;
    }

    /** Keeps the refused answer's members; none goes into {@link #getMessage()}. */
    void attach(@Nullable String code, @Nullable String reason, @Nullable String said) {
        this.errorCode = code;
        this.bodyReasonCode = reason;
        this.serverMessage = said;
    }

    /**
     * Returns the {@code error} member of a refused REST call's body (contract 1.75).
     *
     * @return the code, or {@code null} when the body had none
     */
    public @Nullable String errorCode() {
        return errorCode;
    }

    /**
     * Returns the {@code reason_code} member of a refused REST call's body (contract 1.75).
     * Branch on this, never on a message.
     *
     * @return the code, or {@code null} when the body had none
     */
    public @Nullable String reasonCode() {
        return bodyReasonCode;
    }

    /**
     * Returns the server's own {@code message} (contract 1.75), for a person to read.
     *
     * @return the message, or {@code null} when the body had none
     */
    public @Nullable String serverMessage() {
        return serverMessage;
    }

    void attachLinkOffer(Sensitive offer) {
        this.linkOffer = offer;
    }

    /**
     * Returns the link offer of a {@code 409} from a sign-in through a provider (CONTRACT.md
     * &sect;38.3), for {@code getProviderLinkOffer}.
     *
     * @return the offer, or {@code null} everywhere else and from an older server
     */
    public @Nullable Sensitive linkOffer() {
        return linkOffer;
    }
}
