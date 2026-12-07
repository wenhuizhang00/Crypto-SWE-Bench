package csb.trace;

import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.reflect.Method;
import java.security.KeyPairGeneratorSpi;
import java.security.MessageDigestSpi;
import java.security.SignatureSpi;
import java.util.List;
import javax.crypto.CipherSpi;
import javax.crypto.KeyAgreementSpi;
import javax.crypto.KeyGeneratorSpi;
import javax.crypto.MacSpi;
import javax.crypto.SecretKeyFactorySpi;
import javax.net.ssl.SSLContextSpi;

/** Tracing SPI construction and access to the protected engine methods of the wrapped implementations. */
final class Spis {
    private Spis() {}

    /** Handle on an engine method of an SPI class; requires the SPI's package to be opened to the tracer. */
    static MethodHandle mh(Class<?> owner, String name, Class<?>... params) {
        try {
            Method m = owner.getDeclaredMethod(name, params);
            m.setAccessible(true);
            return MethodHandles.lookup().unreflect(m);
        } catch (ReflectiveOperationException e) {
            throw new IllegalStateException(owner.getName() + "." + name, e);
        }
    }

    /** Rethrows the wrapped implementation's exception unchanged, checked or not. */
    static RuntimeException rethrow(Throwable t) {
        throw Spis.<RuntimeException>sneaky(t);
    }

    @SuppressWarnings("unchecked")
    private static <T extends Throwable> T sneaky(Throwable t) throws T {
        throw (T) t;
    }

    /**
     * Fails when the engine methods cannot be reached, so that tracing is not installed at all. The wrappers resolve
     * their own handles on first use (a solution touches few engine types); if that fails, {@link #wrap} hands out
     * the untraced implementation.
     */
    static void init() throws ClassNotFoundException {
        mh(CipherSpi.class, "engineGetIV");
        for (Class<?> c : List.of(Trace.class, Fp.class, Names.class)) {
            Class.forName(c.getName(), true, c.getClassLoader());
        }
    }

    /** A tracing SPI around {@code impl}, or {@code impl} itself when it is not an SPI of the service's type. */
    static Object wrap(TracingProvider.Wrapped svc, Object impl) {
        try {
            String alg = svc.getAlgorithm();
            switch (svc.getType()) {
                case "Cipher":
                    return impl instanceof CipherSpi s ? new CipherTrace(alg, s) : impl;
                case "MessageDigest":
                    return impl instanceof MessageDigestSpi s ? DigestTrace.of(alg, s) : impl;
                case "Mac":
                    return impl instanceof MacSpi s ? new MacTrace(alg, s) : impl;
                case "Signature":
                    return impl instanceof SignatureSpi s ? SignatureTrace.of(alg, s) : impl;
                case "KeyPairGenerator":
                    return impl instanceof KeyPairGeneratorSpi s ? new KeyPairGenTrace(alg, s) : impl;
                case "KeyGenerator":
                    return impl instanceof KeyGeneratorSpi s ? new KeyGenTrace(alg, s) : impl;
                case "KeyAgreement":
                    return impl instanceof KeyAgreementSpi s ? new KeyAgreementTrace(alg, s) : impl;
                case "SecretKeyFactory":
                    return impl instanceof SecretKeyFactorySpi s ? new SecretKeyFactoryTrace(alg, s) : impl;
                case "SSLContext":
                    return impl instanceof SSLContextSpi s ? new SslContextTrace(svc.requested, s) : impl;
                default:
                    return impl;
            }
        } catch (Throwable t) {  // including a wrapper class that failed to initialize
            return impl;
        }
    }
}
