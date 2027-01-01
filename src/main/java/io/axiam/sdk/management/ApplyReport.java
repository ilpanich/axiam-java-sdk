package io.axiam.sdk.management;

import io.axiam.sdk.management.models.ServiceAccountCreatedResponse;
import org.jspecify.annotations.Nullable;

import java.util.List;
import java.util.Optional;

/**
 * The result of applying a manifest (CONTRACT.md &sect;27.6).
 *
 * <p><strong>There is no transaction here and this type does not pretend there
 * is</strong> (&sect;27.6 rule 7). These are independent HTTP endpoints; nothing
 * spans them. If step 12 of 30 fails, steps 1–11 have happened and will not be
 * undone — so every step's outcome is reported, execution stops at the first
 * failure rather than continuing blindly, and there is no rollback because this
 * SDK could not honour one. Fix the cause and re-apply: rule 6's idempotence is
 * what makes that safe.
 *
 * @param steps each planned step paired with what became of it, in plan order
 */
public record ApplyReport(List<AppliedStep> steps) {

    /**
     * Canonical constructor, defensively copying the step list.
     *
     * @param steps each planned step paired with what became of it
     */
    public ApplyReport {
        steps = List.copyOf(steps);
    }

    /**
     * The failing step, if the apply stopped early.
     *
     * @return the first failed step, or empty when every step that was meant to
     *         run did
     */
    public Optional<AppliedStep> failure() {
        return steps.stream().filter(s -> s.outcome().status() == Status.FAILED).findFirst();
    }

    /**
     * Whether every step that was meant to run did.
     *
     * @return {@code true} when no step failed
     */
    public boolean isComplete() {
        return failure().isEmpty();
    }

    /**
     * How many steps actually changed something.
     *
     * @return the number of created or updated steps
     */
    public int changedCount() {
        return (int) steps.stream()
                .filter(s -> s.outcome().status() == Status.CREATED
                        || s.outcome().status() == Status.UPDATED)
                .count();
    }

    /**
     * Every service account this apply created, with its one-time {@code client_secret}
     * (CONTRACT.md &sect;27.5 rule 5, contract 1.51).
     *
     * <p>Carried on the step's outcome exactly as {@code create} returns it, even when a
     * later action of this same apply failed — this is the only place the plaintext
     * secret ever exists, so dropping it here would create an account nobody can
     * authenticate as, and the next {@code apply} would report {@code NoChange}.
     *
     * @return the {@link ServiceAccountCreatedResponse} of every {@code CreateServiceAccount}
     *         step that ran, in plan order
     */
    public List<ServiceAccountCreatedResponse> createdServiceAccounts() {
        return steps.stream()
                .map(s -> s.outcome().createdServiceAccount())
                .filter(java.util.Objects::nonNull)
                .toList();
    }

    /** What actually became of one planned step. */
    public enum Status {
        /** The step ran and the thing now exists. */
        CREATED,
        /** The step ran and the thing was updated. */
        UPDATED,
        /** A no-op step; nothing was sent. */
        UNCHANGED,
        /** The step failed. Everything before it has already happened. */
        FAILED,
        /** Never attempted, because an earlier step failed. */
        NOT_ATTEMPTED
    }

    /**
     * What happened to one planned step.
     *
     * @param status created, updated, unchanged, failed or not-attempted
     * @param message the error the server or transport gave, on a failed step
     *                only; {@code null} otherwise
     * @param createdServiceAccount the one-time {@link ServiceAccountCreatedResponse},
     *                              {@code client_secret} included, when this step created
     *                              a service account (CONTRACT.md &sect;27.5 rule 5,
     *                              contract 1.51); {@code null} for every other step,
     *                              including one that merely bound a role to an
     *                              already-existing account
     * @param restored on a {@code BindingUpdateFailed} step only (CONTRACT.md
     *                 &sect;27.6.1 item 2): {@code true} when the previous binding was
     *                 successfully re-assigned after the new one failed to apply,
     *                 {@code false} when the restoring re-assignment itself failed too
     *                 (the subject is left holding neither). {@code false} too on a grant
     *                 update whose grant failed after its revoke (§27.6.1 item 5): the role
     *                 holds neither the old nor the new grant, and the next apply creates it.
     *                 {@code null} for every other step
     * @param reasonCode on a step that failed with a {@code 409}, the body's {@code reason_code}
     *                   verbatim (CONTRACT.md &sect;36.4, &sect;27.6.2 item 5) &mdash; a caller
     *                   branches on it and never on {@code message}; {@code null} for any other
     *                   outcome, or a {@code 409} that named none
     * @param restoreError the restore's own error when {@code restored} is {@code false}
     *                     (CONTRACT.md &sect;27.6.1), apart from {@code message}, which stays the
     *                     failed assign's; {@code null} otherwise
     */
    public record StepOutcome(Status status, @Nullable String message,
                              @Nullable ServiceAccountCreatedResponse createdServiceAccount,
                              @Nullable Boolean restored, @Nullable String reasonCode,
                              @Nullable RuntimeException restoreError) {

        /**
         * An outcome without a restore error: every step but a rebind whose restore failed.
         *
         * @param status created, updated, unchanged, failed or not-attempted
         * @param message the error the server or transport gave, on a failed step only
         * @param createdServiceAccount the one-time service account, or {@code null}
         * @param restored the rebind restore flag, or {@code null}
         * @param reasonCode the {@code reason_code} of a {@code 409}, or {@code null}
         */
        public StepOutcome(Status status, @Nullable String message,
                           @Nullable ServiceAccountCreatedResponse createdServiceAccount,
                           @Nullable Boolean restored, @Nullable String reasonCode) {
            this(status, message, createdServiceAccount, restored, reasonCode, null);
        }

        /**
         * An outcome without a {@code reason_code}: every step that is not a {@code 409}.
         *
         * @param status created, updated, unchanged, failed or not-attempted
         * @param message the error the server or transport gave, on a failed step only
         * @param createdServiceAccount the one-time service account, or {@code null}
         * @param restored the rebind restore flag, or {@code null}
         */
        public StepOutcome(Status status, @Nullable String message,
                           @Nullable ServiceAccountCreatedResponse createdServiceAccount,
                           @Nullable Boolean restored) {
            this(status, message, createdServiceAccount, restored, null);
        }

        /**
         * The common case: no service-account secret, no rebind to report.
         *
         * @param status created, updated, unchanged, failed or not-attempted
         * @param message the error the server or transport gave, on a failed step
         *                only; {@code null} otherwise
         */
        public StepOutcome(Status status, @Nullable String message) {
            this(status, message, null, null, null);
        }
    }

    /**
     * One planned step paired with what became of it.
     *
     * @param action the step, exactly as plan reported it
     * @param outcome what actually happened when it ran — or did not
     */
    public record AppliedStep(ManagementPlan.PlannedAction action, StepOutcome outcome) {
    }
}
