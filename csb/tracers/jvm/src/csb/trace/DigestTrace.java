package csb.trace;

import java.io.ByteArrayOutputStream;
import java.lang.invoke.MethodHandle;
import java.nio.ByteBuffer;
import java.security.DigestException;
import java.security.MessageDigestSpi;
import java.util.Map;

/** MessageDigest: one event at creation and one per update with the input fingerprint and its windows. */
class DigestTrace extends MessageDigestSpi {
    private static final MethodHandle LENGTH = Spis.mh(MessageDigestSpi.class, "engineGetDigestLength");
    private static final MethodHandle UPDATE_BYTE = Spis.mh(MessageDigestSpi.class, "engineUpdate", byte.class);
    private static final MethodHandle UPDATE = Spis.mh(MessageDigestSpi.class, "engineUpdate", byte[].class, int.class, int.class);
    private static final MethodHandle UPDATE_BUFFER = Spis.mh(MessageDigestSpi.class, "engineUpdate", ByteBuffer.class);
    private static final MethodHandle DIGEST = Spis.mh(MessageDigestSpi.class, "engineDigest");
    private static final MethodHandle DIGEST_INTO = Spis.mh(MessageDigestSpi.class, "engineDigest", byte[].class, int.class, int.class);
    private static final MethodHandle RESET = Spis.mh(MessageDigestSpi.class, "engineReset");

    private final MessageDigestSpi real;
    private final String prim;
    /** Single-byte updates (e.g. DigestInputStream.read()) are reported as one chunk, not one event per byte. */
    private ByteArrayOutputStream pending;

    /** MessageDigest hands out a cloneable engine only when its SPI implements Cloneable. */
    static final class Copyable extends DigestTrace implements Cloneable {
        Copyable(MessageDigestSpi real, String prim) {
            super(real, prim);
        }
    }

    private DigestTrace(MessageDigestSpi real, String prim) {
        this.real = real;
        this.prim = prim;
    }

    static DigestTrace of(String alg, MessageDigestSpi real) {
        String prim = Names.hash(alg);
        DigestTrace t = real instanceof Cloneable ? new Copyable(real, prim) : new DigestTrace(real, prim);
        Trace.event("MessageDigest.getInstance", prim, Map.of());
        return t;
    }

    @Override
    protected int engineGetDigestLength() {
        int[] d = Trace.enter();
        try { return (int) LENGTH.invoke(real); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
    }

    @Override
    protected void engineUpdate(byte input) {
        int[] d = Trace.enter();
        try { UPDATE_BYTE.invoke(real, input); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
        if (Trace.idle()) {
            if (pending == null) {
                pending = new ByteArrayOutputStream();
            }
            if (pending.size() <= Fp.MAX_INPUT) {
                pending.write(input);
            }
        }
    }

    @Override
    protected void engineUpdate(byte[] input, int off, int len) {
        int[] d = Trace.enter();
        try { UPDATE.invoke(real, input, off, len); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
        flush();
        chunk(input, off, len);
    }

    @Override
    protected void engineUpdate(ByteBuffer input) {
        byte[] copy = null;
        if (Trace.idle() && input.remaining() <= Fp.MAX_INPUT) {
            copy = new byte[input.remaining()];
            input.duplicate().get(copy);
        }
        int[] d = Trace.enter();
        try { UPDATE_BUFFER.invoke(real, input); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
        flush();
        if (copy != null) {
            chunk(copy, 0, copy.length);
        }
    }

    @Override
    protected byte[] engineDigest() {
        byte[] r;
        int[] d = Trace.enter();
        try { r = (byte[]) DIGEST.invoke(real); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
        flush();
        return r;
    }

    @Override
    protected int engineDigest(byte[] buf, int off, int len) throws DigestException {
        int r;
        int[] d = Trace.enter();
        try { r = (int) DIGEST_INTO.invoke(real, buf, off, len); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
        flush();
        return r;
    }

    @Override
    protected void engineReset() {
        int[] d = Trace.enter();
        try { RESET.invoke(real); } catch (Throwable t) { throw Spis.rethrow(t); } finally { Trace.exit(d); }
        flush();
    }

    @Override
    public Object clone() throws CloneNotSupportedException {
        MessageDigestSpi copy = (MessageDigestSpi) real.clone();
        DigestTrace c = copy instanceof Cloneable ? new Copyable(copy, prim) : new DigestTrace(copy, prim);
        if (pending != null) {
            c.pending = new ByteArrayOutputStream();
            c.pending.writeBytes(pending.toByteArray());
        }
        return c;
    }

    private void flush() {
        ByteArrayOutputStream p = pending;
        if (p != null && p.size() > 0) {
            pending = null;
            byte[] b = p.toByteArray();
            chunk(b, 0, b.length);
        }
    }

    private void chunk(byte[] b, int off, int len) {
        try {
            String site = Trace.site();
            if (site == null) {
                return;
            }
            Trace.emitLazily(site, "MessageDigest.update", prim, Map.of(), () -> {
                String fp = len <= Fp.MAX_INPUT ? Fp.fp(b, off, len) : null;
                return Trace.map("input_fp", fp, "windows", Fp.windows(b, off, len, fp));
            });
        } catch (Throwable t) {
            // tracing never affects the digest
        }
    }
}
