package csb.trace;

import java.lang.invoke.MethodHandle;
import java.security.InvalidAlgorithmParameterException;
import java.security.SecureRandom;
import java.security.spec.AlgorithmParameterSpec;
import java.util.Map;
import javax.crypto.KeyGeneratorSpi;
import javax.crypto.SecretKey;

/** KeyGenerator: the cipher a generated secret key is for (aes {key_bits}, des, 3des, rc4, ...). */
final class KeyGenTrace extends KeyGeneratorSpi {
    private static final MethodHandle INIT_RANDOM = Spis.mh(KeyGeneratorSpi.class, "engineInit", SecureRandom.class);
    private static final MethodHandle INIT_SPEC = Spis.mh(KeyGeneratorSpi.class, "engineInit", AlgorithmParameterSpec.class,
            SecureRandom.class);
    private static final MethodHandle INIT_SIZE = Spis.mh(KeyGeneratorSpi.class, "engineInit", int.class, SecureRandom.class);
    private static final MethodHandle GENERATE = Spis.mh(KeyGeneratorSpi.class, "engineGenerateKey");

    private final String alg;
    private final KeyGeneratorSpi real;

    KeyGenTrace(String alg, KeyGeneratorSpi real) {
        this.alg = alg;
        this.real = real;
    }

    @Override
    protected void engineInit(SecureRandom random) {
        int[] d = Trace.enter();
        try { INIT_RANDOM.invoke(real, random); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
    }

    @Override
    protected void engineInit(AlgorithmParameterSpec params, SecureRandom random) throws InvalidAlgorithmParameterException {
        int[] d = Trace.enter();
        try { INIT_SPEC.invoke(real, params, random); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
    }

    @Override
    protected void engineInit(int keysize, SecureRandom random) {
        int[] d = Trace.enter();
        try { INIT_SIZE.invoke(real, keysize, random); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
    }

    @Override
    protected SecretKey engineGenerateKey() {
        SecretKey key;
        int[] d = Trace.enter();
        try { key = (SecretKey) GENERATE.invoke(real); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
        try {
            String prim = Names.cipher(alg);
            if (prim != null && !prim.startsWith("chacha20")) {
                byte[] k = key == null ? null : key.getEncoded();
                Trace.event("KeyGenerator.generateKey", prim, k == null ? Map.of() : Map.of("key_bits", k.length * 8));
            }
        } catch (Throwable t) {
            // tracing never affects key generation
        }
        return key;
    }
}
