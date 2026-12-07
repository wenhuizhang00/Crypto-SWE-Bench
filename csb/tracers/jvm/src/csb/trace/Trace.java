package csb.trace;

import java.io.FileOutputStream;
import java.io.IOException;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.CodeSource;
import java.util.Collection;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;
import java.util.stream.Stream;

/** Event records: call site attribution, repetition caps and the JSON-lines writer. */
final class Trace {
    private Trace() {}

    private static final int REPEAT_CAP = 20;
    private static final int FINGERPRINT_CAP = 1000;
    private static final int MAX_EVENTS = 200_000;
    private static final StackWalker WALKER = StackWalker.getInstance(StackWalker.Option.RETAIN_CLASS_REFERENCE);
    private static final ThreadLocal<int[]> DEPTH = ThreadLocal.withInitial(() -> new int[1]);
    private static final Map<String, AtomicInteger> COUNTS = new ConcurrentHashMap<>();
    private static final AtomicInteger TOTAL = new AtomicInteger();
    private static volatile String file;
    private static volatile Path repo;
    private static long pid;
    private static FileOutputStream out;

    private static final ClassValue<Boolean> SOLUTION = new ClassValue<>() {
        @Override
        protected Boolean computeValue(Class<?> c) {
            try {
                CodeSource cs = c.getProtectionDomain().getCodeSource();
                URL u = cs == null ? null : cs.getLocation();
                if (u == null || !"file".equalsIgnoreCase(u.getProtocol())) {
                    return false;
                }
                Path p = Paths.get(u.toURI());
                // the solution is compiled into a directory (build/); jars are libraries even when vendored in the repo
                return Files.isDirectory(p) && p.toRealPath().startsWith(repo);
            } catch (Throwable t) {
                return false;
            }
        }
    };

    static void init(String traceFile, String traceRepo) {
        pid = ProcessHandle.current().pid();
        if (traceRepo != null && !traceRepo.isEmpty()) {
            Path p = Paths.get(traceRepo);
            try {
                p = p.toRealPath();
            } catch (IOException e) {
                p = p.toAbsolutePath().normalize();
            }
            repo = p;
        }
        file = traceFile;
    }

    /** Entered around every call into a wrapped implementation: crypto it performs internally is not the solution's. */
    static int[] enter() {
        int[] d = DEPTH.get();
        d[0]++;
        return d;
    }

    static void exit(int[] d) {
        d[0]--;
    }

    /** True when a call made now could be recorded (tracing on, not inside a wrapped implementation). */
    static boolean idle() {
        return file != null && DEPTH.get()[0] == 0;
    }

    /**
     * "SourceFile:line" of the solution code making the current crypto call; null when the call is not the solution's
     * own (a library or the JDK using JCA on its own behalf, or the generated CsbMain/CsbHost classes).
     */
    static String site() {
        if (!idle()) {
            return null;
        }
        if (repo == null) {
            return "?";
        }
        return WALKER.walk(Trace::locate);
    }

    private static String locate(Stream<StackWalker.StackFrame> frames) {
        for (Iterator<StackWalker.StackFrame> it = frames.iterator(); it.hasNext(); ) {
            StackWalker.StackFrame f = it.next();
            Class<?> c = f.getDeclaringClass();
            String n = c.getName();
            if (n.startsWith("csb.trace.")) {
                continue;
            }
            if (jdk(c, n)) {
                if (plumbing(n)) {
                    continue;
                }
                return null;
            }
            if (!SOLUTION.get(c)) {
                return null;
            }
            int nested = n.indexOf('$');
            String top = nested > 0 ? n.substring(0, nested) : n;
            if (top.equals("CsbMain") || top.equals("CsbHost")) {
                return null;
            }
            String src = f.getFileName();
            return (src != null ? src : c.getSimpleName()) + ":" + f.getLineNumber();
        }
        return null;
    }

    private static boolean jdk(Class<?> c, String n) {
        if (n.startsWith("java.") || n.startsWith("javax.") || n.startsWith("sun.") || n.startsWith("jdk.")
                || n.startsWith("com.sun.")) {
            return true;
        }
        Module m = c.getModule();
        return m.isNamed() && m.getLayer() == ModuleLayer.boot();
    }

    /**
     * JDK frames that may sit between the solution and a JCA engine (the engine classes and their stream helpers,
     * reflection, collections, executors). Any other JDK frame (TLS, certificate validation, keystores, jar
     * verification, UUID) means the JDK itself is the caller.
     */
    private static boolean plumbing(String n) {
        if (n.startsWith("java.")) {
            return !(n.startsWith("java.security.cert.") || n.startsWith("java.net.") || n.startsWith("java.util.jar.")
                    || n.startsWith("java.util.zip.") || n.equals("java.util.UUID"));
        }
        return n.startsWith("javax.crypto.") || n.startsWith("javax.net.ssl.") || n.startsWith("sun.security.jca.")
                || n.startsWith("jdk.internal.reflect.") || n.startsWith("jdk.internal.misc.") || n.startsWith("jdk.internal.vm.");
    }

    /** Records an event attributed to the current call site, if it is the solution's. */
    static void event(String api, String prim, Map<String, ?> params) {
        event(api, prim, params, null);
    }

    static void event(String api, String prim, Map<String, ?> params, Map<String, ?> extra) {
        try {
            String s = site();
            if (s != null) {
                emit(s, api, prim, params, extra);
            }
        } catch (Throwable t) {
            // never break the solution
        }
    }

    static void emit(String site, String api, String prim, Map<String, ?> params, Map<String, ?> extra) {
        emitLazily(site, api, prim, params, extra == null || extra.isEmpty() ? null : () -> extra);
    }

    /**
     * Writes one record. Identical records without fingerprints are capped per call site as in preload.cjs. Records
     * with fingerprints (hash inputs, key/nonce pairs, passwords) differ from call to call and are all kept, up to a
     * limit per call site and operation so that a hash loop cannot flood the trace; {@code extra} is only computed for
     * records that are written.
     */
    static void emitLazily(String site, String api, String prim, Map<String, ?> params, Supplier<Map<String, ?>> extra) {
        try {
            if (site == null || prim == null) {
                return;
            }
            String op = System.getProperty("csb.op");
            StringBuilder p = new StringBuilder();
            value(p, params == null ? Map.of() : params);
            String key = api + '|' + prim + '|' + p + '|' + site + (extra == null ? "" : "|" + op);
            int n = COUNTS.computeIfAbsent(key, k -> new AtomicInteger()).getAndIncrement();
            if (n >= (extra == null ? REPEAT_CAP : FINGERPRINT_CAP) || TOTAL.incrementAndGet() > MAX_EVENTS) {
                return;
            }
            StringBuilder sb = new StringBuilder(160 + p.length());
            sb.append("{\"pid\":").append(pid).append(",\"op\":");
            value(sb, op);
            sb.append(",\"api\":");
            value(sb, api);
            sb.append(",\"prim\":");
            value(sb, prim);
            sb.append(",\"params\":").append(p).append(",\"site\":");
            value(sb, site);
            if (extra != null) {
                for (Map.Entry<String, ?> e : extra.get().entrySet()) {
                    sb.append(',');
                    value(sb, e.getKey());
                    sb.append(':');
                    value(sb, e.getValue());
                }
            }
            sb.append("}\n");
            write(sb.toString().getBytes(StandardCharsets.UTF_8));
        } catch (Throwable t) {
            // never break the solution
        }
    }

    // unbuffered appends: the record is on disk even if the process is killed right after the call
    private static synchronized void write(byte[] line) throws IOException {
        if (out == null) {
            out = new FileOutputStream(file, true);
        }
        out.write(line);
    }

    /** Insertion-ordered map that allows null values (Map.of does not). */
    static Map<String, Object> map(Object... kv) {
        Map<String, Object> m = new LinkedHashMap<>();
        for (int i = 0; i + 1 < kv.length; i += 2) {
            m.put((String) kv[i], kv[i + 1]);
        }
        return m;
    }

    private static void value(StringBuilder sb, Object v) {
        if (v == null) {
            sb.append("null");
        } else if (v instanceof Number || v instanceof Boolean) {
            sb.append(v);
        } else if (v instanceof Map<?, ?> m) {
            sb.append('{');
            boolean first = true;
            for (Map.Entry<?, ?> e : m.entrySet()) {
                if (!first) {
                    sb.append(',');
                }
                first = false;
                string(sb, String.valueOf(e.getKey()));
                sb.append(':');
                value(sb, e.getValue());
            }
            sb.append('}');
        } else if (v instanceof Collection<?> c) {
            sb.append('[');
            boolean first = true;
            for (Object o : c) {
                if (!first) {
                    sb.append(',');
                }
                first = false;
                value(sb, o);
            }
            sb.append(']');
        } else {
            string(sb, String.valueOf(v));
        }
    }

    private static void string(StringBuilder sb, String s) {
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char ch = s.charAt(i);
            switch (ch) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (ch < 0x20) {
                        sb.append("\\u00").append(Character.forDigit(ch >> 4, 16)).append(Character.forDigit(ch & 0xf, 16));
                    } else {
                        sb.append(ch);
                    }
                }
            }
        }
        sb.append('"');
    }
}
