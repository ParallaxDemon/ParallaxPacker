package com.parallax.keystore.exceptions;

/** The key exists but can no longer be used (auth invalidation, biometric enrollment, OS change). */
public class KeyInvalidatedException extends KeystoreSecurityException {
    public KeyInvalidatedException(String message) {
        super(message);
    }

    public KeyInvalidatedException(String message, Throwable cause) {
        super(message, cause);
    }
}
