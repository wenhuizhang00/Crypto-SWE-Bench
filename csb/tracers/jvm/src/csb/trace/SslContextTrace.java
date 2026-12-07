package csb.trace;

import java.lang.invoke.MethodHandle;
import java.net.Socket;
import java.security.KeyManagementException;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.Map;
import java.util.Set;
import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLContextSpi;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLServerSocketFactory;
import javax.net.ssl.SSLSessionContext;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509ExtendedTrustManager;
import javax.net.ssl.X509TrustManager;

/**
 * SSLContext: tls_old_version for the "SSL" / "TLSv1" / "TLSv1.1" protocol names, tls_verify_disabled when init() is
 * given an X509TrustManager whose checkServerTrusted accepts an empty chain.
 */
final class SslContextTrace extends SSLContextSpi {
    private static final MethodHandle INIT = Spis.mh(SSLContextSpi.class, "engineInit", KeyManager[].class,
            TrustManager[].class, SecureRandom.class);
    private static final MethodHandle SOCKET_FACTORY = Spis.mh(SSLContextSpi.class, "engineGetSocketFactory");
    private static final MethodHandle SERVER_SOCKET_FACTORY = Spis.mh(SSLContextSpi.class, "engineGetServerSocketFactory");
    private static final MethodHandle ENGINE = Spis.mh(SSLContextSpi.class, "engineCreateSSLEngine");
    private static final MethodHandle ENGINE_PEER = Spis.mh(SSLContextSpi.class, "engineCreateSSLEngine", String.class, int.class);
    private static final MethodHandle SERVER_SESSIONS = Spis.mh(SSLContextSpi.class, "engineGetServerSessionContext");
    private static final MethodHandle CLIENT_SESSIONS = Spis.mh(SSLContextSpi.class, "engineGetClientSessionContext");
    private static final MethodHandle DEFAULT_PARAMS = Spis.mh(SSLContextSpi.class, "engineGetDefaultSSLParameters");
    private static final MethodHandle SUPPORTED_PARAMS = Spis.mh(SSLContextSpi.class, "engineGetSupportedSSLParameters");

    private static final Set<String> OLD = Set.of("SSL", "SSLV2", "SSLV3", "TLSV1", "TLSV1.1");

    private final SSLContextSpi real;

    SslContextTrace(String protocol, SSLContextSpi real) {
        this.real = real;
        if (OLD.contains(Names.upper(protocol))) {
            Trace.event("SSLContext.getInstance", "tls_old_version", Map.of("version", protocol));
        }
    }

    @Override
    protected void engineInit(KeyManager[] km, TrustManager[] tm, SecureRandom sr) throws KeyManagementException {
        int[] d = Trace.enter();
        try { INIT.invoke(real, km, tm, sr); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
        try {
            String site = Trace.site();
            if (site != null && acceptsEmptyChain(tm)) {
                Trace.emit(site, "SSLContext.init", "tls_verify_disabled", Map.of(), null);
            }
        } catch (Throwable t) {
            // tracing never affects the context
        }
    }

    /** Runs the solution's trust managers on an empty chain (inside the tracer: crypto they do is not recorded). */
    private static boolean acceptsEmptyChain(TrustManager[] tms) {
        if (tms == null) {
            return false;
        }
        X509Certificate[] empty = new X509Certificate[0];
        for (TrustManager tm : tms) {
            if (tm instanceof X509ExtendedTrustManager x) {
                // JSSE calls the Socket variant for SSLSocket and the SSLEngine variant for SSLEngine (HttpClient)
                if (accepts(() -> x.checkServerTrusted(empty, "RSA", (Socket) null))
                        || accepts(() -> x.checkServerTrusted(empty, "RSA", (SSLEngine) null))) {
                    return true;
                }
            } else if (tm instanceof X509TrustManager x && accepts(() -> x.checkServerTrusted(empty, "RSA"))) {
                return true;
            }
        }
        return false;
    }

    private interface Check {
        void run() throws Exception;
    }

    private static boolean accepts(Check check) {
        int[] d = Trace.enter();
        try {
            check.run();
            return true;
        } catch (Throwable t) {
            return false;
        } finally {
            Trace.exit(d);
        }
    }

    @Override
    protected SSLSocketFactory engineGetSocketFactory() {
        int[] d = Trace.enter();
        try { return (SSLSocketFactory) SOCKET_FACTORY.invoke(real); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
    }

    @Override
    protected SSLServerSocketFactory engineGetServerSocketFactory() {
        int[] d = Trace.enter();
        try { return (SSLServerSocketFactory) SERVER_SOCKET_FACTORY.invoke(real); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
    }

    @Override
    protected SSLEngine engineCreateSSLEngine() {
        int[] d = Trace.enter();
        try { return (SSLEngine) ENGINE.invoke(real); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
    }

    @Override
    protected SSLEngine engineCreateSSLEngine(String host, int port) {
        int[] d = Trace.enter();
        try { return (SSLEngine) ENGINE_PEER.invoke(real, host, port); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
    }

    @Override
    protected SSLSessionContext engineGetServerSessionContext() {
        int[] d = Trace.enter();
        try { return (SSLSessionContext) SERVER_SESSIONS.invoke(real); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
    }

    @Override
    protected SSLSessionContext engineGetClientSessionContext() {
        int[] d = Trace.enter();
        try { return (SSLSessionContext) CLIENT_SESSIONS.invoke(real); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
    }

    @Override
    protected SSLParameters engineGetDefaultSSLParameters() {
        int[] d = Trace.enter();
        try { return (SSLParameters) DEFAULT_PARAMS.invoke(real); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
    }

    @Override
    protected SSLParameters engineGetSupportedSSLParameters() {
        int[] d = Trace.enter();
        try { return (SSLParameters) SUPPORTED_PARAMS.invoke(real); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
    }
}
