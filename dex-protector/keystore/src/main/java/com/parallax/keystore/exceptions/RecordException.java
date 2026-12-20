package com.parallax.keystore.exceptions;

/** Stable recovery categories, without data or provider messages. */
public final class RecordException extends KeystoreSecurityException {
    public enum Reason { MISSING, CORRUPT, UNLOCK_REQUIRED, STORAGE, INTERRUPTED, UNSUPPORTED_ALGORITHM }
    public final Reason reason;

    public RecordException(Reason reason) {
        super(reason.name());
        this.reason = reason;
    }
}
