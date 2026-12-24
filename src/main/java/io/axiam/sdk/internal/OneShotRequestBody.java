package io.axiam.sdk.internal;

import okhttp3.MediaType;
import okhttp3.RequestBody;
import okio.BufferedSink;

import java.io.IOException;

/**
 * A body the transport writes at most once: OkHttp never re-sends it on a fresh connection, so a
 * single-use refresh token cannot reach the server twice.
 */
public final class OneShotRequestBody extends RequestBody {

    private final RequestBody delegate;

    /**
     * Wraps a body.
     *
     * @param delegate the body to write
     */
    public OneShotRequestBody(RequestBody delegate) {
        this.delegate = delegate;
    }

    /**
     * The wrapped body's media type.
     *
     * @return the media type, or {@code null}
     */
    @Override
    public MediaType contentType() {
        return delegate.contentType();
    }

    /**
     * The wrapped body's length.
     *
     * @return the length, or {@code -1}
     * @throws IOException if the length cannot be read
     */
    @Override
    public long contentLength() throws IOException {
        return delegate.contentLength();
    }

    /**
     * Writes the wrapped body.
     *
     * @param sink where to write
     * @throws IOException if writing fails
     */
    @Override
    public void writeTo(BufferedSink sink) throws IOException {
        delegate.writeTo(sink);
    }

    /**
     * Always {@code true}.
     *
     * @return {@code true}
     */
    @Override
    public boolean isOneShot() {
        return true;
    }
}
