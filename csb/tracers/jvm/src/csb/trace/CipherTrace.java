package csb.trace;

import java.lang.invoke.MethodHandle;
import java.nio.ByteBuffer;
import java.security.AlgorithmParameters;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.Key;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.AlgorithmParameterSpec;
import java.util.Arrays;
import java.util.Map;
import java.util.Set;
import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.CipherSpi;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.NoSuchPaddingException;
import javax.crypto.ShortBufferException;
import javax.crypto.interfaces.PBEKey;
import javax.crypto.spec.ChaCha20ParameterSpec;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.PBEParameterSpec;

/**
 * Cipher: algorithm, key size and mode at init (either direction); for encryption one "Cipher.encrypt" event per
 * message with key and nonce fingerprints, so that reuse of a key/nonce pair is detected.
 */
final class CipherTrace extends CipherSpi {
    private static final MethodHandle SET_MODE = Spis.mh(CipherSpi.class, "engineSetMode", String.class);
    private static final MethodHandle SET_PADDING = Spis.mh(CipherSpi.class, "engineSetPadding", String.class);
    private static final MethodHandle BLOCK_SIZE = Spis.mh(CipherSpi.class, "engineGetBlockSize");
    private static final MethodHandle OUTPUT_SIZE = Spis.mh(CipherSpi.class, "engineGetOutputSize", int.class);
    private static final MethodHandle GET_IV = Spis.mh(CipherSpi.class, "engineGetIV");
    private static final MethodHandle GET_PARAMS = Spis.mh(CipherSpi.class, "engineGetParameters");
    private static final MethodHandle INIT = Spis.mh(CipherSpi.class, "engineInit", int.class, Key.class, SecureRandom.class);
    private static final MethodHandle INIT_SPEC = Spis.mh(CipherSpi.class, "engineInit", int.class, Key.class,
            AlgorithmParameterSpec.class, SecureRandom.class);
    private static final MethodHandle INIT_PARAMS = Spis.mh(CipherSpi.class, "engineInit", int.class, Key.class,
            AlgorithmParameters.class, SecureRandom.class);
    private static final MethodHandle UPDATE = Spis.mh(CipherSpi.class, "engineUpdate", byte[].class, int.class, int.class);
    private static final MethodHandle UPDATE_INTO = Spis.mh(CipherSpi.class, "engineUpdate", byte[].class, int.class,
            int.class, byte[].class, int.class);
    private static final MethodHandle UPDATE_BUFFER = Spis.mh(CipherSpi.class, "engineUpdate", ByteBuffer.class, ByteBuffer.class);
    private static final MethodHandle FINAL = Spis.mh(CipherSpi.class, "engineDoFinal", byte[].class, int.class, int.class);
    private static final MethodHandle FINAL_INTO = Spis.mh(CipherSpi.class, "engineDoFinal", byte[].class, int.class,
            int.class, byte[].class, int.class);
    private static final MethodHandle FINAL_BUFFER = Spis.mh(CipherSpi.class, "engineDoFinal", ByteBuffer.class, ByteBuffer.class);
    private static final MethodHandle WRAP = Spis.mh(CipherSpi.class, "engineWrap", Key.class);
    private static final MethodHandle UNWRAP = Spis.mh(CipherSpi.class, "engineUnwrap", byte[].class, String.class, int.class);
    private static final MethodHandle KEY_SIZE = Spis.mh(CipherSpi.class, "engineGetKeySize", Key.class);
    private static final MethodHandle AAD = Spis.mh(CipherSpi.class, "engineUpdateAAD", byte[].class, int.class, int.class);
    private static final MethodHandle AAD_BUFFER = Spis.mh(CipherSpi.class, "engineUpdateAAD", ByteBuffer.class);

    /** Modes whose security depends on a unique IV/nonce per key. */
    private static final Set<String> NONCE_MODES = Set.of("gcm", "ccm", "ocb", "ctr", "cbc", "ofb", "cfb", "cfb8");
    private static final Set<String> UNAUTHENTICATED = Set.of("cbc", "ctr", "cfb", "cfb8", "ofb", "pcbc", "cts");

    private final String alg;
    private final CipherSpi real;
    private String mode;
    private String padding;
    private boolean encrypting;
    private boolean open;
    private String keyFp;
    private String nonceFp;
    private String noncePrim;
    private String nonceMode;

    CipherTrace(String alg, CipherSpi real) {
        this.alg = alg;
        this.real = real;
    }

    @Override
    protected void engineSetMode(String m) throws NoSuchAlgorithmException {
        int[] d = Trace.enter();
        try { SET_MODE.invoke(real, m); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
        mode = m;
    }

    @Override
    protected void engineSetPadding(String p) throws NoSuchPaddingException {
        int[] d = Trace.enter();
        try { SET_PADDING.invoke(real, p); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
        padding = p;
    }

    @Override
    protected int engineGetBlockSize() {
        int[] d = Trace.enter();
        try { return (int) BLOCK_SIZE.invoke(real); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
    }

    @Override
    protected int engineGetOutputSize(int inputLen) {
        int[] d = Trace.enter();
        try { return (int) OUTPUT_SIZE.invoke(real, inputLen); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
    }

    @Override
    protected byte[] engineGetIV() {
        int[] d = Trace.enter();
        try { return (byte[]) GET_IV.invoke(real); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
    }

    @Override
    protected AlgorithmParameters engineGetParameters() {
        int[] d = Trace.enter();
        try { return (AlgorithmParameters) GET_PARAMS.invoke(real); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
    }

    @Override
    protected void engineInit(int opmode, Key key, SecureRandom random) throws InvalidKeyException {
        int[] d = Trace.enter();
        try { INIT.invoke(real, opmode, key, random); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
        initialized(opmode, key, null, null);
    }

    @Override
    protected void engineInit(int opmode, Key key, AlgorithmParameterSpec params, SecureRandom random)
            throws InvalidKeyException, InvalidAlgorithmParameterException {
        int[] d = Trace.enter();
        try { INIT_SPEC.invoke(real, opmode, key, params, random); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
        initialized(opmode, key, params, null);
    }

    @Override
    protected void engineInit(int opmode, Key key, AlgorithmParameters params, SecureRandom random)
            throws InvalidKeyException, InvalidAlgorithmParameterException {
        int[] d = Trace.enter();
        try { INIT_PARAMS.invoke(real, opmode, key, params, random); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
        initialized(opmode, key, null, params);
    }

    @Override
    protected byte[] engineUpdate(byte[] input, int off, int len) {
        byte[] r;
        int[] d = Trace.enter();
        try { r = (byte[]) UPDATE.invoke(real, input, off, len); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
        processed(false);
        return r;
    }

    @Override
    protected int engineUpdate(byte[] input, int off, int len, byte[] output, int outOff) throws ShortBufferException {
        int r;
        int[] d = Trace.enter();
        try { r = (int) UPDATE_INTO.invoke(real, input, off, len, output, outOff); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
        processed(false);
        return r;
    }

    @Override
    protected int engineUpdate(ByteBuffer input, ByteBuffer output) throws ShortBufferException {
        int r;
        int[] d = Trace.enter();
        try { r = (int) UPDATE_BUFFER.invoke(real, input, output); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
        processed(false);
        return r;
    }

    @Override
    protected byte[] engineDoFinal(byte[] input, int off, int len) throws IllegalBlockSizeException, BadPaddingException {
        byte[] r;
        int[] d = Trace.enter();
        try { r = (byte[]) FINAL.invoke(real, input, off, len); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
        processed(true);
        return r;
    }

    @Override
    protected int engineDoFinal(byte[] input, int off, int len, byte[] output, int outOff)
            throws ShortBufferException, IllegalBlockSizeException, BadPaddingException {
        int r;
        int[] d = Trace.enter();
        try { r = (int) FINAL_INTO.invoke(real, input, off, len, output, outOff); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
        processed(true);
        return r;
    }

    @Override
    protected int engineDoFinal(ByteBuffer input, ByteBuffer output)
            throws ShortBufferException, IllegalBlockSizeException, BadPaddingException {
        int r;
        int[] d = Trace.enter();
        try { r = (int) FINAL_BUFFER.invoke(real, input, output); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
        processed(true);
        return r;
    }

    @Override
    protected byte[] engineWrap(Key key) throws IllegalBlockSizeException, InvalidKeyException {
        byte[] r;
        int[] d = Trace.enter();
        try { r = (byte[]) WRAP.invoke(real, key); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
        processed(true);
        return r;
    }

    @Override
    protected Key engineUnwrap(byte[] wrappedKey, String wrappedKeyAlgorithm, int wrappedKeyType)
            throws InvalidKeyException, NoSuchAlgorithmException {
        int[] d = Trace.enter();
        try { return (Key) UNWRAP.invoke(real, wrappedKey, wrappedKeyAlgorithm, wrappedKeyType); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
    }

    @Override
    protected int engineGetKeySize(Key key) throws InvalidKeyException {
        int[] d = Trace.enter();
        try { return (int) KEY_SIZE.invoke(real, key); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
    }

    @Override
    protected void engineUpdateAAD(byte[] src, int off, int len) {
        int[] d = Trace.enter();
        try { AAD.invoke(real, src, off, len); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
        processed(false);
    }

    @Override
    protected void engineUpdateAAD(ByteBuffer src) {
        int[] d = Trace.enter();
        try { AAD_BUFFER.invoke(real, src); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
        processed(false);
    }

    // ---- events --------------------------------------------------------------------------------------------

    private void initialized(int opmode, Key key, AlgorithmParameterSpec spec, AlgorithmParameters params) {
        encrypting = opmode == Cipher.ENCRYPT_MODE || opmode == Cipher.WRAP_MODE;
        open = false;
        nonceFp = null;
        try {
            String site = Trace.site();
            if (site != null) {
                describe(site, opmode, key, spec, params);
            }
        } catch (Throwable t) {
            // tracing never affects the cipher
        }
    }

    /**
     * One event per encrypted message, after the implementation accepted it: SunJCE refuses to encrypt twice with
     * the same GCM key and IV, and a refused message must not count as reuse.
     */
    private void processed(boolean last) {
        if (encrypting && !open && nonceFp != null) {
            try {
                String site = Trace.site();
                if (site != null) {
                    Trace.emit(site, "Cipher.encrypt", noncePrim, Map.of("mode", nonceMode),
                            Trace.map("key_fp", keyFp, "nonce_fp", nonceFp, "direction", "encrypt"));
                }
            } catch (Throwable t) {
                // tracing never affects the cipher
            }
        }
        open = !last;
    }

    private void describe(String site, int opmode, Key key, AlgorithmParameterSpec spec, AlgorithmParameters params) {
        if (Names.upper(alg).startsWith("PBEWITH")) {
            pbe(site, Names.upper(alg), key);  // not a transformation: "PBEWithHmacSHA512/256AndAES_256"
            return;
        }
        String[] t = (alg + "//").split("/", -1);
        String base = Names.upper(t[0]);
        String m = Names.upper(mode != null ? mode : t[1]);
        String pad = Names.upper(padding != null ? padding : t[2]);
        if (base.equals("RSA")) {
            rsa(site, opmode, key, pad);
            return;
        }
        String prim = Names.cipher(base);
        if (prim == null) {
            return;
        }
        byte[] k = key == null ? null : key.getEncoded();
        boolean block = Names.BLOCK_CIPHERS.contains(prim);
        if (prim.equals("3des") && k != null && (k.length == 16 || (k.length == 24 && Arrays.equals(k, 0, 8, k, 16, 24)))) {
            prim = "3des_2key";
        }
        Trace.emit(site, "Cipher.init", prim, k == null ? Map.of() : Map.of("key_bits", k.length * 8), null);
        boolean keyWrap = base.contains("WRAP") || m.equals("KW") || m.equals("KWP");
        String mm = keyWrap ? "" : Names.mode(m, block);
        if (mm.equals("ecb")) {
            Trace.emit(site, "Cipher.init", "mode_ecb", Map.of(), null);
        } else if (UNAUTHENTICATED.contains(mm)) {
            Trace.emit(site, "Cipher.init", "mode_unauthenticated", Map.of("mode", mm), null);
        } else if (mm.equals("gcm")) {
            int tag = tagBits(spec, params);
            Trace.emit(site, "Cipher.init", "mode_gcm", tag > 0 && tag < 128 ? Map.of("tag_bits", tag) : Map.of(), null);
        } else if (mm.equals("ccm") || mm.equals("ocb") || mm.equals("gcm_siv")) {
            Trace.emit(site, "Cipher.init", "mode_" + mm, Map.of(), null);
        }
        if (!encrypting || k == null) {
            return;
        }
        if (prim.equals("chacha20poly1305")) {
            track(k, spec, prim, prim);
        } else if (prim.equals("chacha20")) {
            track(k, spec, prim, "");
        } else if (NONCE_MODES.contains(mm)) {
            track(k, spec, mm.equals("gcm") || mm.equals("ccm") || mm.equals("ocb") ? "mode_" + mm : prim, mm);
        }
    }

    private void track(byte[] key, AlgorithmParameterSpec spec, String prim, String m) {
        byte[] iv = spec instanceof IvParameterSpec s ? s.getIV()
                : spec instanceof GCMParameterSpec s ? s.getIV()
                : spec instanceof ChaCha20ParameterSpec s ? s.getNonce() : null;
        if (iv == null) {
            iv = (byte[]) quietly(GET_IV);  // generated by the provider or taken from AlgorithmParameters
        }
        if (iv != null) {
            keyFp = Fp.fp(key);
            nonceFp = Fp.fp(iv);
            noncePrim = prim;
            nonceMode = m;
        }
    }

    private static int tagBits(AlgorithmParameterSpec spec, AlgorithmParameters params) {
        if (spec instanceof GCMParameterSpec g) {
            return g.getTLen();
        }
        if (params == null) {
            return 0;
        }
        int[] d = Trace.enter();
        try {
            return params.getParameterSpec(GCMParameterSpec.class).getTLen();
        } catch (Throwable t) {
            return 0;
        } finally {
            Trace.exit(d);
        }
    }

    private void rsa(String site, int opmode, Key key, String pad) {
        if (pad.equals("NOPADDING")) {
            Trace.emit(site, "Cipher.init", "rsa_nopad", Map.of(), null);
        } else if (pad.isEmpty() || pad.equals("PKCS1PADDING")) {
            // public-key encryption / private-key decryption; the other pairings are raw signatures
            boolean encrypt = opmode == Cipher.ENCRYPT_MODE || opmode == Cipher.WRAP_MODE;
            if (encrypt ? key instanceof PublicKey : key instanceof PrivateKey) {
                Trace.emit(site, "Cipher.init", "rsa_pkcs1v15_enc", Map.of(), null);
            }
        }
    }

    /** PBEWith<prf>And<cipher>: the cipher (CBC, except RC4) and, for PBES2 (HmacSHA*), its PBKDF2 parameters. */
    private void pbe(String site, String base, Key key) {
        String rest = base.substring("PBEWITH".length());
        int and = rest.lastIndexOf("AND");
        if (and < 0) {
            return;
        }
        String kdf = rest.substring(0, and);
        String c = rest.substring(and + 3);
        int us = c.indexOf('_');
        String prim = Names.cipher(us > 0 ? c.substring(0, us) : c);
        if (prim == null) {
            return;
        }
        String size = us > 0 ? c.substring(us + 1) : "";
        Integer bits = size.matches("[0-9]{1,4}") ? Integer.valueOf(size) : prim.equals("des") ? 64 : prim.equals("3des") ? 192 : null;
        Trace.emit(site, "Cipher.init", prim, bits == null ? Map.of() : Map.of("key_bits", bits), null);
        if (!prim.equals("rc4")) {
            Trace.emit(site, "Cipher.init", "mode_unauthenticated", Map.of("mode", "cbc"), null);
        }
        if (!kdf.startsWith("HMAC")) {
            return;  // PBES1 / PKCS#12 key derivation has no counterpart in the rules; the cipher is what gets judged
        }
        AlgorithmParameters ap = (AlgorithmParameters) quietly(GET_PARAMS);
        PBEParameterSpec ps;
        int[] d = Trace.enter();
        try {
            ps = ap == null ? null : ap.getParameterSpec(PBEParameterSpec.class);
        } catch (Throwable t) {
            ps = null;
        } finally {
            Trace.exit(d);
        }
        if (ps == null) {
            return;
        }
        String pw = null;
        if (key instanceof PBEKey k && k.getPassword() != null) {
            pw = Fp.fp(Fp.utf8(k.getPassword()));
        } else if (key != null && key.getEncoded() != null) {
            pw = Fp.fp(key.getEncoded());
        }
        Trace.emit(site, "Cipher.init", "pbkdf2", Trace.map("prf", Names.hash(kdf.substring(4)), "iterations",
                ps.getIterationCount(), "salt_bits", ps.getSalt() == null ? 0 : ps.getSalt().length * 8), Trace.map("input_fp", pw));
    }

    private Object quietly(MethodHandle getter) {
        int[] d = Trace.enter();
        try {
            return getter.invoke(real);
        } catch (Throwable t) {
            return null;
        } finally {
            Trace.exit(d);
        }
    }
}
