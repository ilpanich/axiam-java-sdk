package io.axiam.sdk.internal;

import org.jspecify.annotations.Nullable;

import java.util.function.Supplier;

/**
 * Holds an operation of several requests (retries, pages, a manifest's steps) to the session its
 * first request is made under: once that session is replaced or ended, nothing more is sent
 * (CONTRACT.md &sect;9 rule 8). The requests run on the thread that runs the operation.
 *
 * <p>Internal plumbing; public only because the callers live in other packages.
 */
public final class OperationPin {

    private static final ThreadLocal<OperationPin> CURRENT = new ThreadLocal<>();

    private @Nullable SessionState session;
    private long generation;

    private OperationPin() {
    }

    /**
     * Runs {@code operation} pinned; inside an operation already pinned, the outer pin stands.
     *
     * @param <T>       what the operation returns
     * @param operation the operation
     * @return its result
     */
    public static <T> T run(Supplier<T> operation) {
        if (CURRENT.get() != null) {
            return operation.get();
        }
        CURRENT.set(new OperationPin());
        try {
            return operation.get();
        } finally {
            CURRENT.remove();
        }
    }

    /**
     * {@code task}, to be run on another thread under this thread's pin. The caller waits for it.
     *
     * @param task the work of the operation in progress
     * @return the task carrying the pin
     */
    public static Runnable carry(Runnable task) {
        OperationPin pin = CURRENT.get();
        if (pin == null) {
            return task;
        }
        return () -> {
            CURRENT.set(pin);
            try {
                task.run();
            } finally {
                CURRENT.remove();
            }
        };
    }

    /**
     * The tag of a request made inside a pinned operation.
     *
     * @param session   the session the request is made with
     * @param sentUnder that session's generation now
     * @return the pinned tag, or {@code null} outside an operation
     */
    public static @Nullable SessionTag tag(SessionState session, long sentUnder) {
        OperationPin pin = CURRENT.get();
        if (pin == null) {
            return null;
        }
        if (pin.session == null) {
            pin.session = session;
            pin.generation = sentUnder;
        }
        return pin.session == session ? new SessionTag(pin.generation, true) : null;
    }
}
