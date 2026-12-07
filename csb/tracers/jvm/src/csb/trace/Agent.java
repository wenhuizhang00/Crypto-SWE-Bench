package csb.trace;

import java.lang.instrument.Instrumentation;
import java.net.URL;
import java.net.URLClassLoader;

/**
 * Crypto-SWE-Bench runtime tracer for JVM solutions (Java, Kotlin, Scala), loaded with -javaagent.
 *
 * Records the JCA calls made by the solution's own code as JSON lines in $CSB_TRACE_FILE, in the record format of
 * csb/tracers/node/preload.cjs. A delegating provider at position 1 wraps the implementation the next provider would
 * have supplied; no bytecode is rewritten. Keys, nonces and passwords are only written as short fingerprints.
 *
 * The tracer runs in its own class loader: the JDK packages it opens to reach the protected engine methods of the
 * wrapped implementations are opened to the tracer only, never to the solution's classes.
 */
public final class Agent {
    private Agent() {}

    public static void premain(String args, Instrumentation inst) {
        try {
            String trace = System.getenv("CSB_TRACE_FILE");
            if (trace == null || trace.isEmpty()) {
                return;
            }
            URL jar = Agent.class.getProtectionDomain().getCodeSource().getLocation();
            ClassLoader loader = new URLClassLoader("csb-trace", new URL[] {jar}, ClassLoader.getPlatformClassLoader());
            Class.forName("csb.trace.Tracer", true, loader).getMethod("install", Instrumentation.class).invoke(null, inst);
        } catch (Throwable t) {
            // tracing is best effort: never keep the solution from starting
        }
    }
}
