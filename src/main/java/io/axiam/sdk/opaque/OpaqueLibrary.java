package io.axiam.sdk.opaque;

import io.axiam.sdk.errors.NetworkError;
import java.io.File;
import java.util.HashMap;
import java.util.Map;
import java.util.function.BiFunction;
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

    /** JNA's {@code Library.OPTION_OPEN_FLAGS}, spelled out so this class does not need JNA to be present. */
    static final String OPTION_OPEN_FLAGS = "open-flags";

    /** Win32 {@code LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR}: the DLL's own directory, for its dependencies. */
    static final int LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR = 0x100;

    /** Win32 {@code LOAD_LIBRARY_SEARCH_DEFAULT_DIRS}: application dir, System32 and added dirs; never the cwd. */
    static final int LOAD_LIBRARY_SEARCH_DEFAULT_DIRS = 0x1000;

    private static @Nullable OpaqueNative attemptLoad() {
        String osName = System.getProperty("os.name", "");
        String override = System.getProperty(LIBRARY_PROPERTY, System.getenv(LIBRARY_ENV));
        return attemptLoad(osName, override, System.getenv("LD_LIBRARY_PATH"),
                (target, options) -> com.sun.jna.Native.load(target, OpaqueNative.class, options));
    }

    /**
     * One load attempt with every input injectable (the platform, the override, {@code
     * LD_LIBRARY_PATH} and the JNA call itself), so a test can observe what would be handed to JNA.
     *
     * @param osName        the {@code os.name} value
     * @param override      the configured path, or {@code null}
     * @param ldLibraryPath the {@code LD_LIBRARY_PATH} value, or {@code null} when unset
     * @param jna           stands in for {@code Native.load(target, OpaqueNative.class, options)}
     * @return the binding, or {@code null} when nothing may be or could be loaded
     */
    static @Nullable OpaqueNative attemptLoad(String osName, @Nullable String override,
            @Nullable String ldLibraryPath,
            BiFunction<String, Map<String, Object>, OpaqueNative> jna) {
        try {
            String target = libraryTarget(osName, override, ldLibraryPath);
            if (target == null) {
                return null;
            }
            // An absolute override must name an existing file. JNA keeps searching after an
            // absolute path fails -- it extracts a classpath resource of the same relative name,
            // which can resolve against the working directory -- so a path that is not a file is
            // never handed over.
            if (!LIBRARY_NAME.equals(target)) {
                File file = new File(target);
                if (!file.isAbsolute() || !file.isFile()) {
                    return null;
                }
            }
            return jna.apply(target, loadOptions(osName));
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
     * The JNA options for {@code Native.load}. On Windows, {@code open-flags} selects
     * {@code LoadLibraryExW}'s {@code LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS}
     * so the DLL's own dependencies resolve from its directory and the system directories, never
     * the working directory. JNA's default there is {@code LOAD_WITH_ALTERED_SEARCH_PATH}, which is
     * mutually exclusive with these flags, so it is replaced rather than combined. The DLL load
     * directory flag requires an absolute path, which the Windows override rule already guarantees.
     *
     * @param osName the {@code os.name} value
     * @return the options map, empty off Windows
     */
    static Map<String, Object> loadOptions(String osName) {
        Map<String, Object> options = new HashMap<>();
        if (osName.startsWith("Windows")) {
            options.put(OPTION_OPEN_FLAGS,
                    LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS);
        }
        return options;
    }

    /**
     * Whether every element of an {@code LD_LIBRARY_PATH} value is absolute. An empty element
     * ({@code a::b}, a leading or trailing colon) is read by the loader as the working directory and
     * a relative one resolves against it. Unset or empty has no elements, which is safe.
     *
     * @param value the variable's value, or {@code null} when unset
     * @return whether the bare name may be searched on it
     */
    static boolean ldLibraryPathIsSafe(@Nullable String value) {
        if (value == null || value.isEmpty()) {
            return true;
        }
        // limit -1 keeps trailing empty elements: "/a:" has an empty last element.
        for (String element : value.split(":", -1)) {
            if (!element.startsWith("/")) {
                return false;
            }
        }
        return true;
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
     * loader path, none of which includes the working directory there UNLESS
     * {@code LD_LIBRARY_PATH} (injected as {@code ldLibraryPath}, which seeds
     * {@code java.library.path} and the loader's own search) has an empty or
     * relative element: the base name is then refused. ({@code jna.library.path}
     * and a relative {@code DT_RUNPATH} of the JVM are the deployer's.) macOS
     * and Windows get no default at all: JNA's fallback for a base name is a
     * leaf-name {@code dlopen} or {@code LoadLibrary}, and the JVM's default
     * {@code java.library.path} on both includes {@code "."}, so the working
     * directory could supply the library that later receives the password.
     *
     * @param osName   the {@code os.name} system property, injectable for tests
     * @param override the configured path, or {@code null} when unset
     * @param ldLibraryPath the {@code LD_LIBRARY_PATH} value, or {@code null} when unset
     * @return the absolute override, the Linux base name, or {@code null}
     */
    static @Nullable String libraryTarget(String osName, @Nullable String override,
            @Nullable String ldLibraryPath) {
        boolean windows = osName.startsWith("Windows");
        if (override != null && !override.isBlank()) {
            return isAbsolute(override, windows) ? override : null;
        }
        if (windows || osName.startsWith("Mac") || osName.startsWith("Darwin")) {
            return null;
        }
        return ldLibraryPathIsSafe(ldLibraryPath) ? LIBRARY_NAME : null;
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
                    + "java.library.path also works unless LD_LIBRARY_PATH has an empty or relative "
                    + "element, which is refused: fix it or set the override. This SDK's `jna` dependency is optional, so also "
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
