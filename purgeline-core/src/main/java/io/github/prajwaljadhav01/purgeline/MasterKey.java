package io.github.prajwaljadhav01.purgeline;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Wraps and unwraps consent keys before they touch the database, so a copy of the
 * key table alone can't decrypt anything.
 *
 * <p>v1 holds the master key in memory (from a file or an environment variable).
 * Keep it in a secret manager; Vault / KMS providers are planned.
 */
public final class MasterKey {

    private static final int NONCE_BYTES = 12;
    private static final int TAG_BITS = 128;

    private final SecretKeySpec key;

    private MasterKey(byte[] raw) {
        if (raw.length != 32) {
            throw new IllegalArgumentException("master key must be 32 bytes (AES-256), got " + raw.length);
        }
        this.key = new SecretKeySpec(raw, "AES");
    }

    /** A fresh random master key. Print it with {@link #toBase64()} once and store it safely. */
    public static MasterKey generate() {
        return new MasterKey(Bytes.random(32));
    }

    /** Reads a master key written by {@link #toBase64()}. */
    public static MasterKey fromBase64(String encoded) {
        return new MasterKey(Bytes.unb64(encoded.trim()));
    }

    public String toBase64() {
        return Bytes.b64(key.getEncoded());
    }

    /** Encrypts a consent key. The handle is bound in, so a wrapped key can't be moved to another row. */
    String wrap(String handle, byte[] dataKey) {
        try {
            byte[] nonce = Bytes.random(NONCE_BYTES);
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, nonce));
            c.updateAAD(("pl-wrap|" + handle).getBytes(StandardCharsets.UTF_8));
            byte[] ct = c.doFinal(dataKey);
            return Bytes.b64(ByteBuffer.allocate(nonce.length + ct.length).put(nonce).put(ct).array());
        } catch (GeneralSecurityException e) {
            throw new PurgelineException("could not wrap key", e);
        }
    }

    byte[] unwrap(String handle, String wrapped) {
        try {
            byte[] all = Bytes.unb64(wrapped);
            byte[] nonce = Arrays.copyOfRange(all, 0, NONCE_BYTES);
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, nonce));
            c.updateAAD(("pl-wrap|" + handle).getBytes(StandardCharsets.UTF_8));
            return c.doFinal(all, NONCE_BYTES, all.length - NONCE_BYTES);
        } catch (GeneralSecurityException e) {
            throw new PurgelineException("could not unwrap key " + handle + " (wrong master key?)", e);
        }
    }
}
