package com.parallax.keystore.exceptions;

/** Base failure for hardware key management. Never carries key material in its message. */
public class KeystoreSecurityException extends RuntimeException {
    public KeystoreSecurityException(String message) {
        super(message);
    }

    public KeystoreSecurityException(String message, Throwable cause) {
        super(message, cause);
    }
}
