package io.axiam.sdk.opaque;

import io.axiam.sdk.errors.NetworkError;
import org.jspecify.annotations.Nullable;

/**
 * Loads {@code libaxiam_opaque_ffi} once per process, memoizing failure as
 * well as success.
 *
 * <p>Two independent things can be absent, and both are normal:
 *
 * <ul>
 *   <li><strong>JNA.</strong> {@code net.java.dev.jna:jna} is an
 *       <em>optional</em> dependency of this SDK, so it does not reach a
 *       consumer's classpath transitively. A REST/gRPC consumer whose tenant
 *       does not use OPAQUE should not be made to carry it.</li>
 *   <li><strong>The shared library.</strong> It is a Rust {@code cdylib}
 *       published as a per-platform asset of the AXIAM release, not an
 *       artifact on Maven Central.</li>
 * </ul>
 *
 * <p>Either absence makes {@link Opaque#available()} report {@code false}
 * rather than throwing, so an application chooses the password path up front
 * instead of discovering the gap mid-login. Memoizing the failure matters as
 * much as memoizing the success: retrying {@code dlopen} on every login is a
 * per-request filesystem walk for a file that is not going to appear.
 */
final class OpaqueLibrary {

    /** Overrides the search: an absolute path to the shared library. A relative one is refused. */
    static final String LIBRARY_PROPERTY = "axiam.opaque.library";

    /** The environment variable form of {@link #LIBRARY_PROPERTY}. */
    static final String LIBRARY_ENV = "AXIAM_OPAQUE_LIBRARY";

    /**
     * The base name JNA expands per platform: {@code libaxiam_opaque_ffi.so},
     * {@code libaxiam_opaque_ffi.dylib}, {@code axiam_opaque_ffi.dll}.
     */
    private static final String LIBRARY_NAME = "axiam_opaque_ffi";

    private static final Object LOCK = new Object();

    private static @Nullable OpaqueNative library;
    private static boolean attempted;

    private OpaqueLibrary() {
    }

    /**
     * The library, or {@code null} when it — or JNA — is not present.
     *
     * @return the loaded binding, or {@code null}
     */
    static @Nullable OpaqueNative load() {
        synchronized (LOCK) {
            if (attempted) {
                return library;
            }
            attempted = true;
            library = attemptLoad();
            return library;
        }
    }

    private static @Nullable OpaqueNative attemptLoad() {
        try {
            String override = System.getProperty(LIBRARY_PROPERTY, System.getenv(LIBRARY_ENV));
            String target = libraryTarget(System.getProperty("os.name", ""), override);
            if (target == null) {
                return null;
            }
            return com.sun.jna.Native.load(target, OpaqueNative.class);
        } catch (NoClassDefFoundError | UnsatisfiedLinkError | RuntimeException e) {
            // NoClassDefFoundError: JNA itself is absent (optional dependency).
            // UnsatisfiedLinkError: JNA is here, the shared library is not, or
            // it loaded and is missing our symbols -- some other library of the
            // same name on the search path, which must be treated as absent
            // rather than called into.
            return null;
        }
    }

    /**
     * The exact string handed to JNA's {@code Native.load}, or {@code null}
     * when nothing may be loaded at all (SB-31, audit lead N26).
     *
     * <p>The override ({@value #LIBRARY_PROPERTY} or {@value #LIBRARY_ENV})
     * wins when set, but only as an absolute path: a relative one resolves
     * against the working directory, and is refused.
     *
     * <p>Without it, Linux keeps the base name, which JNA expands and searches
     * on {@code jna.library.path}, {@code java.library.path} and the system
     * loader path, none of which includes the working directory there. macOS
     * and Windows get no default at all: JNA's fallback for a base name is a
     * leaf-name {@code dlopen} or {@code LoadLibrary}, and the JVM's default
     * {@code java.library.path} on both includes {@code "."}, so the working
     * directory could supply the library that later receives the password.
     *
     * @param osName   the {@code os.name} system property, injectable for tests
     * @param override the configured path, or {@code null} when unset
     * @return the absolute override, the Linux base name, or {@code null}
     */
    static @Nullable String libraryTarget(String osName, @Nullable String override) {
        boolean windows = osName.startsWith("Windows");
        if (override != null && !override.isBlank()) {
            return isAbsolute(override, windows) ? override : null;
        }
        if (windows || osName.startsWith("Mac") || osName.startsWith("Darwin")) {
            return null;
        }
        return LIBRARY_NAME;
    }

    /**
     * Whether {@code path} is absolute, judged without touching the host. On
     * Windows only a drive-qualified ({@code C:\...}, {@code C:/...}) or UNC
     * ({@code \\server\share}) path counts.
     *
     * @param path    the configured path
     * @param windows whether Windows path rules apply
     * @return whether the loader may hand {@code path} over as given
     */
    private static boolean isAbsolute(String path, boolean windows) {
        if (!windows) {
            return path.startsWith("/");
        }
        return path.matches("(?s)^(?:[A-Za-z]:[\\\\/]|[\\\\/]{2}).*");
    }

    /**
     * The library, or a refusal naming the artifact.
     *
     * <p>Never an {@link io.axiam.sdk.errors.AuthError}: absent is a
     * deployment fact, and reporting it as a credential failure would send a
     * user off to reset a password that works.
     *
     * @return the loaded binding
     * @throws NetworkError when it cannot be loaded
     */
    static OpaqueNative require() {
        OpaqueNative loaded = load();
        if (loaded == null) {
            throw new NetworkError("OPAQUE is not available: the shared library "
                    + "`libaxiam_opaque_ffi` could not be loaded. Download the asset for your "
                    + "platform from the axiam release page, then set -D" + LIBRARY_PROPERTY
                    + "=/absolute/path/to/it (or the " + LIBRARY_ENV + " environment variable); "
                    + "an absolute path is required on macOS and Windows, and on Linux "
                    + "java.library.path also works. This SDK's `jna` dependency is optional, so also "
                    + "check that net.java.dev.jna:jna is on the classpath.");
        }
        return loaded;
    }

    /**
     * Installs a binding, bypassing the loader. Test-only.
     *
     * @param stub the binding to install, or {@code null} for "absent"
     */
    static void setForTests(@Nullable OpaqueNative stub) {
        synchronized (LOCK) {
            library = stub;
            attempted = true;
        }
    }

    /** Forgets the memoized load. Test-only. */
    static void resetForTests() {
        synchronized (LOCK) {
            library = null;
            attempted = false;
        }
    }
}
