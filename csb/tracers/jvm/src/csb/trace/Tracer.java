package csb.trace;

import java.lang.instrument.Instrumentation;
import java.security.Security;
import java.util.Map;
import java.util.Set;

/** Installs the tracer (called by {@link Agent} inside the tracer's own class loader). */
public final class Tracer {
    private Tracer() {}

    public static void install(Instrumentation inst) throws Exception {
        if (Security.getProvider(TracingProvider.NAME) != null) {
            return;
        }
        Set<Module> tracer = Set.of(Tracer.class.getModule());
        inst.redefineModule(Object.class.getModule(), Set.of(), Map.of(),
                Map.of("java.security", tracer, "javax.crypto", tracer, "javax.net.ssl", tracer), Set.of(), Map.of());
        Spis.init();
        Trace.init(System.getenv("CSB_TRACE_FILE"), System.getenv("CSB_TRACE_REPO"));
        // Load every configured provider before the first traced lookup: a lookup made while a provider is still
        // loading must not make Security.getProviders() drop that provider from the list.
        Security.getProviders();
        Security.insertProviderAt(new TracingProvider(), 1);
    }
}
