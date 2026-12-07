package csb.trace;

import java.security.InvalidAlgorithmParameterException;
import java.security.KeyPair;
import java.security.KeyPairGeneratorSpi;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.interfaces.DSAKey;
import java.security.interfaces.ECKey;
import java.security.interfaces.EdECKey;
import java.security.interfaces.RSAKey;
import java.security.interfaces.XECKey;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.NamedParameterSpec;
import java.util.Map;
import javax.crypto.interfaces.DHKey;

/**
 * KeyPairGenerator: rsa / dsa / dh {bits}, EC {curve, bits}, x25519 / x448 / ed25519 / ed448, ML-KEM / ML-DSA
 * {param_set}, read from the generated key so that provider defaults are covered too. The SPI methods are public.
 */
final class KeyPairGenTrace extends KeyPairGeneratorSpi {
    private final String alg;
    private final KeyPairGeneratorSpi real;
    private String named;

    KeyPairGenTrace(String alg, KeyPairGeneratorSpi real) {
        this.alg = alg;
        this.real = real;
    }

    @Override
    public void initialize(int keysize, SecureRandom random) {
        int[] d = Trace.enter();
        try {
            real.initialize(keysize, random);
        } finally {
            Trace.exit(d);
        }
    }

    @Override
    public void initialize(AlgorithmParameterSpec params, SecureRandom random) throws InvalidAlgorithmParameterException {
        int[] d = Trace.enter();
        try {
            real.initialize(params, random);
        } finally {
            Trace.exit(d);
        }
        named = params instanceof NamedParameterSpec n ? n.getName() : null;
    }

    @Override
    public KeyPair generateKeyPair() {
        KeyPair kp;
        int[] d = Trace.enter();
        try {
            kp = real.generateKeyPair();
        } finally {
            Trace.exit(d);
        }
        try {
            String site = Trace.site();
            if (site != null && kp != null) {
                describe(site, kp.getPublic());
            }
        } catch (Throwable t) {
            // tracing never affects key generation
        }
        return kp;
    }

    private void describe(String site, PublicKey pub) {
        String api = "KeyPairGenerator.generateKeyPair";
        if (pub instanceof RSAKey || pub instanceof DSAKey || pub instanceof DHKey) {
            String prim = pub instanceof RSAKey ? "rsa" : pub instanceof DSAKey ? "dsa" : "dh";
            Trace.emit(site, api, prim, Map.of("bits", Names.bits(pub)), null);
        } else if (pub instanceof ECKey k) {
            // generic EC key: the ec_sig_op / ec_ka_op markers tell the judge whether it serves ECDSA or ECDH
            Trace.emit(site, api, "ecdsa", Names.ec(k.getParams(), "bits"), null);
        } else if (pub instanceof XECKey || pub instanceof EdECKey) {
            String prim = Names.edwards(pub, alg);
            if (prim != null) {
                Trace.emit(site, api, prim, Map.of(), null);
            }
        } else {
            // the parameter set may only be named by the key, the initialize() spec or the requested algorithm
            Object[] pq = null;
            for (String n : new String[] {pub == null ? null : pub.getAlgorithm(), named, alg}) {
                Object[] q = n == null ? null : Names.postQuantum(n);
                if (q != null && (pq == null || pq[1] == null)) {
                    pq = q;
                }
            }
            if (pq != null) {
                Trace.emit(site, api, (String) pq[0], pq[1] == null ? Map.of() : Map.of("param_set", pq[1]), null);
            }
        }
    }
}
