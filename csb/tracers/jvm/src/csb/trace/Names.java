package csb.trace;

import java.security.Key;
import java.security.interfaces.DSAKey;
import java.security.interfaces.ECKey;
import java.security.interfaces.EdECKey;
import java.security.interfaces.RSAKey;
import java.security.interfaces.XECKey;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.NamedParameterSpec;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import javax.crypto.interfaces.DHKey;

/** JCA algorithm names and keys mapped to the primitive vocabulary of preload.cjs / sitecustomize.py. */
final class Names {
    private Names() {}

    static final Set<String> BLOCK_CIPHERS =
            Set.of("aes", "3des", "des", "rc2", "blowfish", "idea", "cast5", "seed", "camellia", "sm4", "aria");

    static String upper(String s) {
        return s == null ? "" : s.trim().toUpperCase(Locale.ROOT);
    }

    /** md5, sha1, sha256, ... for "MD5", "SHA", "SHA-1", "SHA-256", "SHA3-256", "SHA-512/256", "HmacSHA256"'s "SHA256". */
    static String hash(String name) {
        String n = upper(name).replace("-", "").replace("_", "");
        if (n.equals("SHA") || n.equals("SHA1")) {
            return "sha1";
        }
        if (n.startsWith("SHA3")) {
            return "sha3";
        }
        if (n.startsWith("SHA512")) {
            return "sha512";  // SHA-512/224 and SHA-512/256 cost the same as SHA-512
        }
        if (n.startsWith("BLAKE2")) {
            return "blake2";
        }
        if (n.equals("RIPEMD160") || n.equals("RMD160")) {
            return "ripemd160";
        }
        return n.toLowerCase(Locale.ROOT);
    }

    /** hmac_sha256 etc. for a Mac algorithm; null for other MACs and the PKCS#12 HmacPBE* variants. */
    static String hmac(String alg) {
        String a = upper(alg);
        if (!a.startsWith("HMAC") || a.startsWith("HMACPBE")) {
            return null;
        }
        return "hmac_" + hash(a.substring(4));
    }

    /** Primitive of a symmetric cipher algorithm ("AES", "AES_256", "DESede", "RC4", "ChaCha20-Poly1305") or null. */
    static String cipher(String base) {
        String b = upper(base);
        if (b.startsWith("AES") || b.equals("RIJNDAEL")) {
            return "aes";
        }
        if (b.startsWith("DESEDE") || b.equals("TRIPLEDES") || b.equals("3DES")) {
            return "3des";
        }
        if (b.equals("DES")) {
            return "des";
        }
        if (b.equals("RC4") || b.equals("ARCFOUR") || b.equals("ARC4")) {
            return "rc4";
        }
        return switch (b) {
            case "RC2" -> "rc2";
            case "BLOWFISH" -> "blowfish";
            case "IDEA" -> "idea";
            case "CAST5", "CAST128" -> "cast5";
            case "SEED" -> "seed";
            case "CAMELLIA" -> "camellia";
            case "SM4" -> "sm4";
            case "ARIA" -> "aria";
            case "CHACHA20-POLY1305", "CHACHA20POLY1305" -> "chacha20poly1305";
            case "CHACHA20", "CHACHA" -> "chacha20";
            default -> null;
        };
    }

    /** Normalised mode ("ecb", "cbc", "ctr", "cfb", "cfb8", "ofb", "gcm", ...); a block cipher without one is ECB. */
    static String mode(String m, boolean blockCipher) {
        String u = upper(m);
        if (u.isEmpty()) {
            return blockCipher ? "ecb" : "";
        }
        if (u.equals("CFB8")) {
            return "cfb8";
        }
        if (u.startsWith("CFB")) {
            return "cfb";
        }
        if (u.startsWith("OFB")) {
            return "ofb";
        }
        if (u.equals("SIC")) {
            return "ctr";
        }
        if (u.equals("GCM-SIV") || u.equals("GCMSIV")) {
            return "gcm_siv";
        }
        return u.toLowerCase(Locale.ROOT);
    }

    /** {curve, <bitsKey>} for an EC key; bitsKey is "bits" for generated keys and "curve_bits" for keys in use. */
    static Map<String, Object> ec(ECParameterSpec p, String bitsKey) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("curve", curve(p));
        m.put(bitsKey, p.getOrder().bitLength());
        return m;
    }

    private static String curve(ECParameterSpec p) {
        if (!p.getClass().getName().startsWith("sun.")) {
            try {
                Object n = p.getClass().getMethod("getName").invoke(p);  // e.g. Bouncy Castle's ECNamedCurveSpec
                if (n instanceof String s && !s.isEmpty()) {
                    return s;
                }
            } catch (Throwable t) {
                // not a named-curve class
            }
        }
        String s = String.valueOf(p);  // JDK named curves: "secp256r1 [NIST P-256,X9.62 prime256v1] (1.2.840.10045.3.1.7)"
        int sp = s.indexOf(' ');
        String first = sp > 0 ? s.substring(0, sp) : s;
        return !s.contains("@") && first.matches("[A-Za-z][A-Za-z0-9_.-]*") ? first : "";
    }

    /** x25519 / x448 / ed25519 / ed448 for XDH and EdDSA keys or algorithm names, else null. */
    static String edwards(Key key, String alg) {
        AlgorithmParameterSpec p = key instanceof XECKey x ? x.getParams() : key instanceof EdECKey e ? e.getParams() : null;
        String n = upper(p instanceof NamedParameterSpec ns ? ns.getName() : alg);
        return switch (n) {
            case "X25519", "XDH" -> "x25519";
            case "X448" -> "x448";
            case "ED25519", "EDDSA" -> "ed25519";
            case "ED448" -> "ed448";
            default -> null;
        };
    }

    /** {prim, param_set} for ML-KEM / ML-DSA names ("ML-KEM-768", "ML-DSA-65"), {"slhdsa", null} for SLH-DSA, else null. */
    static Object[] postQuantum(String name) {
        String n = upper(name).replace("_", "-");
        String prim = n.startsWith("ML-KEM") || n.startsWith("MLKEM") ? "mlkem"
                : n.startsWith("ML-DSA") || n.startsWith("MLDSA") ? "mldsa"
                : n.startsWith("SLH-DSA") || n.startsWith("SLHDSA") ? "slhdsa" : null;
        if (prim == null) {
            return null;
        }
        String digits = n.replaceAll("^[^0-9]*([0-9]+).*$", "$1");
        Integer set = prim.equals("slhdsa") || digits.equals(n) ? null : Integer.valueOf(digits);
        return new Object[] {prim, set};
    }

    /** Modulus / group size of an RSA, DSA or DH key, else -1. */
    static int bits(Key key) {
        if (key instanceof RSAKey k) {
            return k.getModulus().bitLength();
        }
        if (key instanceof DSAKey k && k.getParams() != null) {
            return k.getParams().getP().bitLength();
        }
        if (key instanceof DHKey k) {
            return k.getParams().getP().bitLength();
        }
        if (key instanceof ECKey k) {
            return k.getParams().getOrder().bitLength();
        }
        return -1;
    }
}
