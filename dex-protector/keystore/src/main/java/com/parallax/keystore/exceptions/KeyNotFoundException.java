package com.parallax.keystore.exceptions;

/** No live key is registered for the requested logical name and version. */
public class KeyNotFoundException extends KeystoreSecurityException {
    public KeyNotFoundException(String message) {
        super(message);
    }
}
