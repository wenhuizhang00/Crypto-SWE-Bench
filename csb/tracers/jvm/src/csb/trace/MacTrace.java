package csb.trace;

import java.lang.invoke.MethodHandle;
import java.nio.ByteBuffer;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.Key;
import java.security.spec.AlgorithmParameterSpec;
import java.util.Map;
import javax.crypto.MacSpi;

/** Mac: hmac_<hash> with the key size at init. */
final class MacTrace extends MacSpi {
    private static final MethodHandle LENGTH = Spis.mh(MacSpi.class, "engineGetMacLength");
    private static final MethodHandle INIT = Spis.mh(MacSpi.class, "engineInit", Key.class, AlgorithmParameterSpec.class);
    private static final MethodHandle UPDATE_BYTE = Spis.mh(MacSpi.class, "engineUpdate", byte.class);
    private static final MethodHandle UPDATE = Spis.mh(MacSpi.class, "engineUpdate", byte[].class, int.class, int.class);
    private static final MethodHandle UPDATE_BUFFER = Spis.mh(MacSpi.class, "engineUpdate", ByteBuffer.class);
    private static final MethodHandle FINAL = Spis.mh(MacSpi.class, "engineDoFinal");
    private static final MethodHandle RESET = Spis.mh(MacSpi.class, "engineReset");

    private final String alg;
    private final MacSpi real;

    MacTrace(String alg, MacSpi real) {
        this.alg = alg;
        this.real = real;
    }

    @Override
    protected int engineGetMacLength() {
        int[] d = Trace.enter();
        try { return (int) LENGTH.invoke(real); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
    }

    @Override
    protected void engineInit(Key key, AlgorithmParameterSpec params) throws InvalidKeyException, InvalidAlgorithmParameterException {
        int[] d = Trace.enter();
        try { INIT.invoke(real, key, params); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
        try {
            String prim = Names.hmac(alg);
            byte[] k = key == null ? null : key.getEncoded();
            if (prim != null) {
                Trace.event("Mac.init", prim, k == null ? Map.of() : Map.of("key_bits", k.length * 8));
            }
        } catch (Throwable t) {
            // tracing never affects the MAC
        }
    }

    @Override
    protected void engineUpdate(byte input) {
        int[] d = Trace.enter();
        try { UPDATE_BYTE.invoke(real, input); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
    }

    @Override
    protected void engineUpdate(byte[] input, int off, int len) {
        int[] d = Trace.enter();
        try { UPDATE.invoke(real, input, off, len); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
    }

    @Override
    protected void engineUpdate(ByteBuffer input) {
        int[] d = Trace.enter();
        try { UPDATE_BUFFER.invoke(real, input); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
    }

    @Override
    protected byte[] engineDoFinal() {
        int[] d = Trace.enter();
        try { return (byte[]) FINAL.invoke(real); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
    }

    @Override
    protected void engineReset() {
        int[] d = Trace.enter();
        try { RESET.invoke(real); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
    }

    @Override
    public Object clone() throws CloneNotSupportedException {
        return new MacTrace(alg, (MacSpi) real.clone());
    }
}
