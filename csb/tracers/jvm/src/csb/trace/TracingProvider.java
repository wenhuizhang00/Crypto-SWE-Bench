package csb.trace;

import java.security.NoSuchAlgorithmException;
import java.security.Provider;
import java.security.Security;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Provider at position 1 that answers every lookup of a traced engine type with the service the next provider would
 * have supplied, wrapped so that the engine gets a tracing SPI delegating to the real implementation. Wrapped services
 * keep the real provider, algorithm name and attributes, so JCA selection and getProvider() are unchanged.
 */
@SuppressWarnings("serial")  // installed in-process only, never serialized
final class TracingProvider extends Provider {
    static final String NAME = "CsbTrace";

    private static final Map<String, String> TYPES = new HashMap<>();
    static {
        for (String t : List.of("Cipher", "Mac", "MessageDigest", "SecretKeyFactory", "KeyPairGenerator", "KeyGenerator",
                "KeyAgreement", "Signature", "SSLContext")) {
            TYPES.put(t.toLowerCase(Locale.ROOT), t);
        }
    }

    private static final String[] ATTRIBUTES = {"SupportedModes", "SupportedPaddings", "SupportedKeyClasses",
        "SupportedKeyFormats", "KeySize", "ImplementedIn", "ValidationAlgorithm"};
    private static final ThreadLocal<int[]> RESOLVING = ThreadLocal.withInitial(() -> new int[1]);

    private final Map<List<Object>, Service> services = new ConcurrentHashMap<>();

    TracingProvider() {
        super(NAME, "2026.12", "Crypto-SWE-Bench runtime tracer (delegates to the next provider)");
    }

    @Override
    public Service getService(String type, String algorithm) {
        String t = type == null || algorithm == null ? null : TYPES.get(type.toLowerCase(Locale.ROOT));
        int[] resolving = RESOLVING.get();
        if (t == null || resolving[0] > 0) {
            return null;
        }
        resolving[0]++;
        try {
            for (Provider p : Security.getProviders()) {
                if (p == this || NAME.equals(p.getName())) {
                    continue;
                }
                Service real = p.getService(t, algorithm);
                if (real != null) {
                    return services.computeIfAbsent(List.of(t, algorithm.toUpperCase(Locale.ROOT), real),
                            k -> new Wrapped(real, algorithm));
                }
            }
        } catch (Throwable e) {
            // fall back to the untraced provider list
        } finally {
            resolving[0]--;
        }
        return null;
    }

    private static Map<String, String> attributes(Service real) {
        Map<String, String> m = new HashMap<>();
        for (String a : ATTRIBUTES) {
            String v = real.getAttribute(a);
            if (v != null) {
                m.put(a, v);
            }
        }
        return m;
    }

    /** The real service with a tracing SPI around each new instance. */
    static final class Wrapped extends Service {
        final Service real;
        /** Name the caller asked for: SSLContext "SSL" is an alias of the real service "TLS". */
        final String requested;

        Wrapped(Service real, String requested) {
            super(real.getProvider(), real.getType(), real.getAlgorithm(), real.getClassName(), null, attributes(real));
            this.real = real;
            this.requested = requested;
        }

        @Override
        public Object newInstance(Object constructorParameter) throws NoSuchAlgorithmException {
            return Spis.wrap(this, real.newInstance(constructorParameter));
        }

        @Override
        public boolean supportsParameter(Object parameter) {
            return real.supportsParameter(parameter);
        }

        @Override
        public String toString() {
            return real.toString();
        }
    }
}
