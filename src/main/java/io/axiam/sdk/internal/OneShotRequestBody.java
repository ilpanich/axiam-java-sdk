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

    @Override
    public MediaType contentType() {
        return delegate.contentType();
    }

    @Override
    public long contentLength() throws IOException {
        return delegate.contentLength();
    }

    @Override
    public void writeTo(BufferedSink sink) throws IOException {
        delegate.writeTo(sink);
    }

    @Override
    public boolean isOneShot() {
        return true;
    }
}
