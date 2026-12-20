package com.parallax.keystore.attestation;

/** Atomic, shared server-side replay guard for issued challenges. */
public interface AttestationReplayCache {
    /** Consume once; return true for unavailable storage or an already used challenge. */
    boolean isReplay(byte[] challenge, long nowMillis);
}
