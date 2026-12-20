package com.parallax.keystore.attestation;

import java.util.Arrays;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Single-process reference replay cache. A multi-instance server must replace this with a shared
 * store (Redis/DB) with an atomic SET-NX on the server challenge; otherwise a proof can be replayed on a
 * different node.
 */
public final class InMemoryAttestationReplayCache implements AttestationReplayCache {
    private final Map<NonceKey, Long> seen = new ConcurrentHashMap<>();
    private final long lifetimeMillis;
    private final int maxEntries;

    public InMemoryAttestationReplayCache(long lifetimeMillis, int maxEntries) {
        if (lifetimeMillis <= 0 || maxEntries <= 0) {
            throw new IllegalArgumentException("lifetime and capacity must be positive");
        }
        this.lifetimeMillis = lifetimeMillis;
        this.maxEntries = maxEntries;
    }

    boolean covers(long validityMillis) { return lifetimeMillis >= validityMillis; }

    @Override
    public synchronized boolean isReplay(byte[] nonce, long nowMillis) {
        if (seen.size() >= maxEntries) {
            evictExpired(nowMillis);
        }
        NonceKey key = new NonceKey(nonce);
        if (seen.size() >= maxEntries || seen.containsKey(key)) {
            return true;
        }
        seen.put(key, nowMillis);
        return false;
    }

    private void evictExpired(long nowMillis) {
        for (Map.Entry<NonceKey, Long> entry : seen.entrySet()) {
            if (nowMillis - entry.getValue() > lifetimeMillis) {
                seen.remove(entry.getKey());
            }
        }
    }

    private static final class NonceKey {
        private final byte[] value;
        private final int hash;

        NonceKey(byte[] value) {
            this.value = value.clone();
            this.hash = Arrays.hashCode(value);
        }

        @Override
        public boolean equals(Object other) {
            return other instanceof NonceKey && Arrays.equals(value, ((NonceKey) other).value);
        }

        @Override
        public int hashCode() {
            return hash;
        }
    }
}
