package dev.velora.framework.container;

import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Function;

/** IoC Dependency Injection Container supporting transient, singleton, and request-scoped bindings. */
public class Container {
    private record Binding(Function<Container, Object> factory, boolean singleton, boolean scoped) {}

    private final Map<String, Binding> bindings = new ConcurrentHashMap<>();
    private final Map<String, Object> instances = new ConcurrentHashMap<>();
    private final ThreadLocal<Map<String, Object>> scopeStore = new ThreadLocal<>();
    private final ThreadLocal<Set<String>> resolving = ThreadLocal.withInitial(HashSet::new);

    public void bind(String key, Function<Container, Object> factory) {
        bindings.put(key, new Binding(factory, false, false));
    }

    public void singleton(String key, Function<Container, Object> factory) {
        bindings.put(key, new Binding(factory, true, false));
    }

    public void scoped(String key, Function<Container, Object> factory) {
        bindings.put(key, new Binding(factory, false, true));
    }

    public void instance(String key, Object value) {
        instances.put(key, value);
    }

    public <T> T runInScope(java.util.function.Supplier<T> fn) {
        scopeStore.set(new ConcurrentHashMap<>());
        try {
            return fn.get();
        } finally {
            scopeStore.remove();
        }
    }

    @SuppressWarnings("unchecked")
    public <T> T make(String key, Class<T> type) {
        if (instances.containsKey(key)) {
            return type.cast(instances.get(key));
        }
        Binding b = bindings.get(key);
        if (b == null) {
            throw new IllegalStateException("Container binding not found: " + key);
        }
        if (b.scoped()) {
            Map<String, Object> scopedMap = scopeStore.get();
            if (scopedMap != null && scopedMap.containsKey(key)) {
                return type.cast(scopedMap.get(key));
            }
        }
        Set<String> active = resolving.get();
        if (!active.add(key)) {
            throw new IllegalStateException("Circular dependency detected while resolving: " + key);
        }
        Object inst;
        try {
            inst = b.factory().apply(this);
        } finally {
            active.remove(key);
        }
        if (b.singleton()) {
            instances.put(key, inst);
        } else if (b.scoped() && scopeStore.get() != null) {
            scopeStore.get().put(key, inst);
        }
        return (T) inst;
    }
}
