package csb.trace;

import java.lang.invoke.MethodHandle;
import java.nio.ByteBuffer;
import java.security.AlgorithmParameters;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.InvalidParameterException;
import java.security.Key;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.SignatureException;
import java.security.SignatureSpi;
import java.security.interfaces.DSAKey;
import java.security.interfaces.ECKey;
import java.security.interfaces.EdECKey;
import java.security.interfaces.RSAKey;
import java.security.spec.AlgorithmParameterSpec;
import java.util.Map;

/**
 * Signature: at initSign/initVerify the scheme (ecdsa with the key's curve, ed25519, rsa_pkcs1v15_sig / rsa_pss, dsa)
 * plus an MD5/SHA-1 message digest. ECDSA also emits the ec_sig_op marker that tells the judge generic EC keys are
 * signature keys. Sizes of keys used only for verification are not "bits": they may be test keys the solution must
 * reject.
 */
class SignatureTrace extends SignatureSpi {
    // The (key, AlgorithmParameterSpec) init variants are package-private in java.security; their default
    // implementation calls engineSetParameter and the public init methods below, which delegate.
    private static final MethodHandle INIT_VERIFY = Spis.mh(SignatureSpi.class, "engineInitVerify", PublicKey.class);
    private static final MethodHandle INIT_SIGN = Spis.mh(SignatureSpi.class, "engineInitSign", PrivateKey.class);
    private static final MethodHandle INIT_SIGN_RANDOM = Spis.mh(SignatureSpi.class, "engineInitSign", PrivateKey.class,
            SecureRandom.class);
    private static final MethodHandle UPDATE_BYTE = Spis.mh(SignatureSpi.class, "engineUpdate", byte.class);
    private static final MethodHandle UPDATE = Spis.mh(SignatureSpi.class, "engineUpdate", byte[].class, int.class, int.class);
    private static final MethodHandle UPDATE_BUFFER = Spis.mh(SignatureSpi.class, "engineUpdate", ByteBuffer.class);
    private static final MethodHandle SIGN = Spis.mh(SignatureSpi.class, "engineSign");
    private static final MethodHandle SIGN_INTO = Spis.mh(SignatureSpi.class, "engineSign", byte[].class, int.class, int.class);
    private static final MethodHandle VERIFY = Spis.mh(SignatureSpi.class, "engineVerify", byte[].class);
    private static final MethodHandle VERIFY_RANGE = Spis.mh(SignatureSpi.class, "engineVerify", byte[].class, int.class, int.class);
    private static final MethodHandle SET_PARAM = Spis.mh(SignatureSpi.class, "engineSetParameter", String.class, Object.class);
    private static final MethodHandle SET_SPEC = Spis.mh(SignatureSpi.class, "engineSetParameter", AlgorithmParameterSpec.class);
    private static final MethodHandle GET_PARAMS = Spis.mh(SignatureSpi.class, "engineGetParameters");
    private static final MethodHandle GET_PARAM = Spis.mh(SignatureSpi.class, "engineGetParameter", String.class);

    private final String alg;
    private final SignatureSpi real;

    /** Signature hands out a cloneable engine only when its SPI implements Cloneable. */
    static final class Copyable extends SignatureTrace implements Cloneable {
        Copyable(String alg, SignatureSpi real) {
            super(alg, real);
        }
    }

    private SignatureTrace(String alg, SignatureSpi real) {
        this.alg = alg;
        this.real = real;
    }

    static SignatureTrace of(String alg, SignatureSpi real) {
        return real instanceof Cloneable ? new Copyable(alg, real) : new SignatureTrace(alg, real);
    }

    @Override
    protected void engineInitVerify(PublicKey key) throws InvalidKeyException {
        int[] d = Trace.enter();
        try { INIT_VERIFY.invoke(real, key); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
        initialized(key, false);
    }

    @Override
    protected void engineInitSign(PrivateKey key) throws InvalidKeyException {
        int[] d = Trace.enter();
        try { INIT_SIGN.invoke(real, key); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
        initialized(key, true);
    }

    @Override
    protected void engineInitSign(PrivateKey key, SecureRandom random) throws InvalidKeyException {
        int[] d = Trace.enter();
        try { INIT_SIGN_RANDOM.invoke(real, key, random); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
        initialized(key, true);
    }

    @Override
    protected void engineUpdate(byte b) throws SignatureException {
        int[] d = Trace.enter();
        try { UPDATE_BYTE.invoke(real, b); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
    }

    @Override
    protected void engineUpdate(byte[] b, int off, int len) throws SignatureException {
        int[] d = Trace.enter();
        try { UPDATE.invoke(real, b, off, len); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
    }

    @Override
    protected void engineUpdate(ByteBuffer input) {
        int[] d = Trace.enter();
        try { UPDATE_BUFFER.invoke(real, input); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
    }

    @Override
    protected byte[] engineSign() throws SignatureException {
        int[] d = Trace.enter();
        try { return (byte[]) SIGN.invoke(real); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
    }

    @Override
    protected int engineSign(byte[] out, int off, int len) throws SignatureException {
        int[] d = Trace.enter();
        try { return (int) SIGN_INTO.invoke(real, out, off, len); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
    }

    @Override
    protected boolean engineVerify(byte[] sig) throws SignatureException {
        int[] d = Trace.enter();
        try { return (boolean) VERIFY.invoke(real, sig); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
    }

    @Override
    protected boolean engineVerify(byte[] sig, int off, int len) throws SignatureException {
        int[] d = Trace.enter();
        try { return (boolean) VERIFY_RANGE.invoke(real, sig, off, len); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
    }

    @Override
    @Deprecated
    protected void engineSetParameter(String param, Object value) throws InvalidParameterException {
        int[] d = Trace.enter();
        try { SET_PARAM.invoke(real, param, value); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
    }

    @Override
    protected void engineSetParameter(AlgorithmParameterSpec params) throws InvalidAlgorithmParameterException {
        int[] d = Trace.enter();
        try { SET_SPEC.invoke(real, params); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
    }

    @Override
    protected AlgorithmParameters engineGetParameters() {
        int[] d = Trace.enter();
        try { return (AlgorithmParameters) GET_PARAMS.invoke(real); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
    }

    @Override
    @Deprecated
    protected Object engineGetParameter(String param) throws InvalidParameterException {
        int[] d = Trace.enter();
        try { return GET_PARAM.invoke(real, param); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
    }

    @Override
    public Object clone() throws CloneNotSupportedException {
        return of(alg, (SignatureSpi) real.clone());
    }

    private void initialized(Key key, boolean sign) {
        try {
            String site = Trace.site();
            if (site == null) {
                return;
            }
            String api = sign ? "Signature.initSign" : "Signature.initVerify";
            String a = Names.upper(alg);
            int with = a.indexOf("WITH");
            String digest = with > 0 ? Names.hash(a.substring(0, with)) : "";
            String scheme = with > 0 ? a.substring(with + 4) : a;
            if (digest.equals("md5") || digest.equals("sha1")) {
                Trace.emit(site, api, digest, Map.of(), null);
            }
            String edwards = Names.edwards(key, a);
            Object[] pq = Names.postQuantum(a);
            if (key instanceof ECKey || scheme.startsWith("ECDSA") || scheme.startsWith("ECDDSA")) {
                Trace.emit(site, api, "ec_sig_op", Map.of(), null);
                if (key instanceof ECKey k) {
                    Trace.emit(site, api, "ecdsa", Names.ec(k.getParams(), "curve_bits"), null);
                }
            } else if (key instanceof EdECKey || edwards != null) {
                Trace.emit(site, api, edwards != null ? edwards : "ed25519", Map.of(), null);
            } else if (key instanceof RSAKey || scheme.startsWith("RSA")) {
                String prim = a.contains("PSS") ? "rsa_pss" : "rsa_pkcs1v15_sig";
                int bits = Names.bits(key);
                Trace.emit(site, api, prim, sign && bits > 0 ? Map.of("bits", bits) : Map.of(), null);
            } else if (key instanceof DSAKey || scheme.startsWith("DSA")) {
                int bits = Names.bits(key);
                Trace.emit(site, api, "dsa", sign && bits > 0 ? Map.of("bits", bits) : Map.of(), null);
            } else if (pq != null) {
                Trace.emit(site, api, (String) pq[0], pq[1] == null ? Map.of() : Map.of("param_set", pq[1]), null);
            }
        } catch (Throwable t) {
            // tracing never affects the signature
        }
    }
}
