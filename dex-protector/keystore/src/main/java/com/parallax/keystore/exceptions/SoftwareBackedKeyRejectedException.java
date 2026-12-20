package com.parallax.keystore.exceptions;

/** Hardware backing was not established. Rejected existing keys are not deleted. */
public class SoftwareBackedKeyRejectedException extends HardwareUnavailableException {
    public SoftwareBackedKeyRejectedException(String message) {
        super(message);
    }
}
