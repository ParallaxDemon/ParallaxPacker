package com.parallax.keystore.exceptions;

/** The device cannot satisfy the configured hardware security level. */
public class HardwareUnavailableException extends KeystoreSecurityException {
    public HardwareUnavailableException(String message) {
        super(message);
    }

    public HardwareUnavailableException(String message, Throwable cause) {
        super(message, cause);
    }
}
