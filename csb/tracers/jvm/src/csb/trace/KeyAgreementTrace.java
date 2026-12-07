package csb.trace;

import java.lang.invoke.MethodHandle;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.Key;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.security.interfaces.ECKey;
import java.security.spec.AlgorithmParameterSpec;
import java.util.Map;
import javax.crypto.KeyAgreementSpi;
import javax.crypto.SecretKey;
import javax.crypto.ShortBufferException;
import javax.crypto.interfaces.DHKey;

/**
 * KeyAgreement: ecdh {curve, curve_bits} plus the ec_ka_op marker (generic EC keys serve ECDH), x25519 / x448,
 * dh {bits}; recorded at init from the local private key.
 */
final class KeyAgreementTrace extends KeyAgreementSpi {
    private static final MethodHandle INIT = Spis.mh(KeyAgreementSpi.class, "engineInit", Key.class, SecureRandom.class);
    private static final MethodHandle INIT_SPEC = Spis.mh(KeyAgreementSpi.class, "engineInit", Key.class,
            AlgorithmParameterSpec.class, SecureRandom.class);
    private static final MethodHandle DO_PHASE = Spis.mh(KeyAgreementSpi.class, "engineDoPhase", Key.class, boolean.class);
    private static final MethodHandle SECRET = Spis.mh(KeyAgreementSpi.class, "engineGenerateSecret");
    private static final MethodHandle SECRET_INTO = Spis.mh(KeyAgreementSpi.class, "engineGenerateSecret", byte[].class, int.class);
    private static final MethodHandle SECRET_KEY = Spis.mh(KeyAgreementSpi.class, "engineGenerateSecret", String.class);

    private final String alg;
    private final KeyAgreementSpi real;

    KeyAgreementTrace(String alg, KeyAgreementSpi real) {
        this.alg = alg;
        this.real = real;
    }

    @Override
    protected void engineInit(Key key, SecureRandom random) throws InvalidKeyException {
        int[] d = Trace.enter();
        try { INIT.invoke(real, key, random); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
        initialized(key);
    }

    @Override
    protected void engineInit(Key key, AlgorithmParameterSpec params, SecureRandom random)
            throws InvalidKeyException, InvalidAlgorithmParameterException {
        int[] d = Trace.enter();
        try { INIT_SPEC.invoke(real, key, params, random); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
        initialized(key);
    }

    @Override
    protected Key engineDoPhase(Key key, boolean lastPhase) throws InvalidKeyException, IllegalStateException {
        int[] d = Trace.enter();
        try { return (Key) DO_PHASE.invoke(real, key, lastPhase); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
    }

    @Override
    protected byte[] engineGenerateSecret() throws IllegalStateException {
        int[] d = Trace.enter();
        try { return (byte[]) SECRET.invoke(real); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
    }

    @Override
    protected int engineGenerateSecret(byte[] sharedSecret, int offset) throws IllegalStateException, ShortBufferException {
        int[] d = Trace.enter();
        try { return (int) SECRET_INTO.invoke(real, sharedSecret, offset); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
    }

    @Override
    protected SecretKey engineGenerateSecret(String algorithm)
            throws IllegalStateException, NoSuchAlgorithmException, InvalidKeyException {
        int[] d = Trace.enter();
        try { return (SecretKey) SECRET_KEY.invoke(real, algorithm); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
    }

    private void initialized(Key key) {
        try {
            String site = Trace.site();
            if (site == null) {
                return;
            }
            String api = "KeyAgreement.init";
            if (key instanceof ECKey k) {
                Trace.emit(site, api, "ec_ka_op", Map.of(), null);
                Trace.emit(site, api, "ecdh", Names.ec(k.getParams(), "curve_bits"), null);
            } else if (key instanceof DHKey) {
                Trace.emit(site, api, "dh", Map.of("bits", Names.bits(key)), null);
            } else {
                String prim = Names.edwards(key, alg);
                if (prim != null && prim.startsWith("x")) {
                    Trace.emit(site, api, prim, Map.of(), null);
                }
            }
        } catch (Throwable t) {
            // tracing never affects the key agreement
        }
    }
}
