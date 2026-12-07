package csb.trace;

import java.lang.invoke.MethodHandle;
import java.security.InvalidKeyException;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.KeySpec;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactorySpi;
import javax.crypto.spec.PBEKeySpec;

/** SecretKeyFactory PBKDF2With<prf>: pbkdf2 {prf, iterations, salt_bits} with the password's fingerprint. */
final class SecretKeyFactoryTrace extends SecretKeyFactorySpi {
    private static final MethodHandle GENERATE = Spis.mh(SecretKeyFactorySpi.class, "engineGenerateSecret", KeySpec.class);
    private static final MethodHandle KEY_SPEC = Spis.mh(SecretKeyFactorySpi.class, "engineGetKeySpec", SecretKey.class, Class.class);
    private static final MethodHandle TRANSLATE = Spis.mh(SecretKeyFactorySpi.class, "engineTranslateKey", SecretKey.class);

    private final String alg;
    private final SecretKeyFactorySpi real;

    SecretKeyFactoryTrace(String alg, SecretKeyFactorySpi real) {
        this.alg = alg;
        this.real = real;
    }

    @Override
    protected SecretKey engineGenerateSecret(KeySpec spec) throws InvalidKeySpecException {
        SecretKey key;
        int[] d = Trace.enter();
        try { key = (SecretKey) GENERATE.invoke(real, spec); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
        try {
            String a = Names.upper(alg);
            if (a.startsWith("PBKDF2WITHHMAC") && spec instanceof PBEKeySpec p) {
                String prf = Names.hash(a.substring("PBKDF2WITHHMAC".length()).replace("AND8BIT", ""));
                char[] pw = p.getPassword();
                byte[] salt = p.getSalt();
                Trace.event("SecretKeyFactory.generateSecret", "pbkdf2",
                        Trace.map("prf", prf, "iterations", p.getIterationCount(), "salt_bits", salt == null ? 0 : salt.length * 8),
                        Trace.map("input_fp", pw == null ? null : Fp.fp(Fp.utf8(pw))));
            }
        } catch (Throwable t) {
            // tracing never affects key derivation
        }
        return key;
    }

    @Override
    protected KeySpec engineGetKeySpec(SecretKey key, Class<?> keySpec) throws InvalidKeySpecException {
        int[] d = Trace.enter();
        try { return (KeySpec) KEY_SPEC.invoke(real, key, keySpec); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
    }

    @Override
    protected SecretKey engineTranslateKey(SecretKey key) throws InvalidKeyException {
        int[] d = Trace.enter();
        try { return (SecretKey) TRANSLATE.invoke(real, key); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
    }
}
