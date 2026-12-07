package csb.trace;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;

/**
 * Fingerprints: the first 16 hex chars of SHA-256, as in the other tracers. SHA-256 is computed here rather than
 * through JCA so that the tracer never traces itself.
 */
final class Fp {
    private Fp() {}

    /** Larger inputs are never a key, nonce or password; they are not fingerprinted. */
    static final int MAX_INPUT = 65536;

    private static final char[] HEX = "0123456789abcdef".toCharArray();
    private static final int[] K = {
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    };

    // repeated hashing of the same data (e.g. every login of one user) must not pay for its windows again
    private static final Map<String, List<String>> WINDOWS = new LinkedHashMap<>(256, 0.75f, true) {
        @Override
        protected boolean removeEldestEntry(Map.Entry<String, List<String>> eldest) {
            return size() > 512;
        }
    };

    static String fp(byte[] b) {
        return b == null ? null : fp(b, 0, b.length);
    }

    static String fp(byte[] b, int off, int len) {
        int[] h = sha256(b, off, len);
        char[] out = new char[16];
        for (int i = 0; i < 16; i++) {
            out[i] = HEX[(h[i >> 3] >>> (28 - 4 * (i & 7))) & 0xf];
        }
        return new String(out);
    }

    static byte[] utf8(char[] chars) {
        ByteBuffer bb = StandardCharsets.UTF_8.encode(CharBuffer.wrap(chars));
        byte[] out = new byte[bb.remaining()];
        bb.get(out);
        return out;
    }

    /**
     * Fingerprints of the 8..64-byte prefixes and suffixes of hashed data (8..512 bytes long), so that the judge can
     * tell whether a hash input contains a known test password, e.g. sha256(salt + password).
     */
    static List<String> windows(byte[] b, int off, int len, String whole) {
        if (len < 8 || len > 512) {
            return null;
        }
        if (whole != null) {
            synchronized (WINDOWS) {
                List<String> hit = WINDOWS.get(whole);
                if (hit != null) {
                    return hit;
                }
            }
        }
        LinkedHashSet<String> out = new LinkedHashSet<>();
        for (int k = 8; k <= Math.min(64, len); k++) {
            out.add(fp(b, off, k));
            out.add(fp(b, off + len - k, k));
        }
        List<String> w = List.copyOf(out);
        if (whole != null) {
            synchronized (WINDOWS) {
                WINDOWS.put(whole, w);
            }
        }
        return w;
    }

    private static int[] sha256(byte[] m, int off, int len) {
        int[] h = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
        int[] w = new int[64];
        int blocks = len >>> 6;
        for (int i = 0; i < blocks; i++) {
            compress(h, w, m, off + (i << 6));
        }
        int rem = len - (blocks << 6);
        byte[] tail = new byte[rem < 56 ? 64 : 128];
        System.arraycopy(m, off + (blocks << 6), tail, 0, rem);
        tail[rem] = (byte) 0x80;
        long bits = (long) len << 3;
        for (int i = 0; i < 8; i++) {
            tail[tail.length - 1 - i] = (byte) (bits >>> (8 * i));
        }
        for (int p = 0; p < tail.length; p += 64) {
            compress(h, w, tail, p);
        }
        return h;
    }

    private static void compress(int[] h, int[] w, byte[] b, int p) {
        for (int t = 0; t < 16; t++, p += 4) {
            w[t] = (b[p] << 24) | ((b[p + 1] & 0xff) << 16) | ((b[p + 2] & 0xff) << 8) | (b[p + 3] & 0xff);
        }
        for (int t = 16; t < 64; t++) {
            int x = w[t - 15];
            int y = w[t - 2];
            int s0 = Integer.rotateRight(x, 7) ^ Integer.rotateRight(x, 18) ^ (x >>> 3);
            int s1 = Integer.rotateRight(y, 17) ^ Integer.rotateRight(y, 19) ^ (y >>> 10);
            w[t] = w[t - 16] + s0 + w[t - 7] + s1;
        }
        int a = h[0], bb = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int t = 0; t < 64; t++) {
            int t1 = hh + (Integer.rotateRight(e, 6) ^ Integer.rotateRight(e, 11) ^ Integer.rotateRight(e, 25))
                    + ((e & f) ^ (~e & g)) + K[t] + w[t];
            int t2 = (Integer.rotateRight(a, 2) ^ Integer.rotateRight(a, 13) ^ Integer.rotateRight(a, 22))
                    + ((a & bb) ^ (a & c) ^ (bb & c));
            hh = g;
            g = f;
            f = e;
            e = d + t1;
            d = c;
            c = bb;
            bb = a;
            a = t1 + t2;
        }
        h[0] += a;
        h[1] += bb;
        h[2] += c;
        h[3] += d;
        h[4] += e;
        h[5] += f;
        h[6] += g;
        h[7] += hh;
    }
}
