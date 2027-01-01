package io.github.prajwaljadhav01.purgeline;

/** Unchecked wrapper for storage and crypto failures. */
public class PurgelineException extends RuntimeException {

    public PurgelineException(String message) {
        super(message);
    }

    public PurgelineException(String message, Throwable cause) {
        super(message, cause);
    }
}
