package io.github.prajwaljadhav01.purgeline;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Encrypts and tokenises personal fields with the person's consent key.
 *
 * <p>Formats (safe to store in any string column, Kafka value, Pinot or Parquet):
 * <pre>
 *   pl1:&lt;handle&gt;:&lt;base64url(nonce | ciphertext | tag)&gt;   encrypted value, AES-256-GCM
 *   plt1:&lt;handle&gt;:&lt;base64url(hmac)&gt;                       token: same input, same output, per person
 * </pre>
 * The handle is random, so ciphertext does not reveal who it belongs to. The column name is
 * bound in as associated data, so a value copied into another column won't decrypt.
 *
 * <p>Use tokens for columns you join or group by (for example a patient id in Pinot). They stay
 * consistent for one person and one grant, and become meaningless once the key is shredded.
 *
 * <p>Keys are cached for {@code cacheTtl}. After a shred, a cached key can keep decrypting for
 * at most that long. Keep it short (the default is 30 seconds).
 */
public final class FieldCipher {

    public static final String CIPHER_PREFIX = "pl1:";
    public static final String TOKEN_PREFIX = "plt1:";

    private static final int NONCE_BYTES = 12;
    private static final int TAG_BITS = 128;
    private static final int TOKEN_BYTES = 16;
    private static final int CACHE_MAX = 10_000;

    private final KeyStore keys;
    private final Clock clock;
    private final Duration cacheTtl;
    private final Map<String, Cached> cache = new LinkedHashMap<>(256, 0.75f, true) {
        @Override
        protected boolean removeEldestEntry(Map.Entry<String, Cached> eldest) {
            return size() > CACHE_MAX;
        }
    };

    private final Map<String, ActiveHandle> activeCache = new LinkedHashMap<>(256, 0.75f, true) {
        @Override
        protected boolean removeEldestEntry(Map.Entry<String, ActiveHandle> eldest) {
            return size() > CACHE_MAX;
        }
    };

    private record Cached(byte[] encKey, byte[] tokenKey, Instant loadedAt) {}

    private record ActiveHandle(String handle, Instant loadedAt) {}

    public FieldCipher(KeyStore keys, Duration cacheTtl, Clock clock) {
        this.keys = keys;
        this.cacheTtl = cacheTtl;
        this.clock = clock;
    }

    public FieldCipher(KeyStore keys) {
        this(keys, Duration.ofSeconds(30), Clock.systemUTC());
    }

    /**
     * Encrypts a value for this person and purpose. Returns empty when the person has no
     * active consent for the purpose: there is nothing lawful to store, so the caller should
     * drop the value rather than keep plaintext. A value that is already encrypted is returned
     * unchanged, so pipeline retries don't double-encrypt.
     */
    public Optional<String> encrypt(String principalId, String purposeId, String column, String value) {
        if (value == null) {
            return Optional.empty();
        }
        if (isProtected(value)) {
            return Optional.of(value);
        }
        Optional<String> active = activeHandle(principalId, purposeId);
        if (active.isEmpty()) {
            return Optional.empty();
        }
        String handle = active.get();
        Optional<Cached> k = load(handle);
        if (k.isEmpty()) {
            return Optional.empty();
        }
        try {
            byte[] nonce = Bytes.random(NONCE_BYTES);
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(k.get().encKey(), "AES"), new GCMParameterSpec(TAG_BITS, nonce));
            c.updateAAD(aad(handle, column));
            byte[] ct = c.doFinal(value.getBytes(StandardCharsets.UTF_8));
            byte[] body = ByteBuffer.allocate(nonce.length + ct.length).put(nonce).put(ct).array();
            return Optional.of(CIPHER_PREFIX + handle + ":" + Bytes.b64(body));
        } catch (GeneralSecurityException e) {
            throw new PurgelineException("encryption failed", e);
        }
    }

    /**
     * Decrypts a value. Returns empty if the key was shredded (the data is erased), or if the
     * value isn't a purgeline ciphertext. Throws if the value was tampered with.
     */
    public Optional<String> decrypt(String column, String value) {
        if (value == null || !value.startsWith(CIPHER_PREFIX)) {
            return Optional.empty();
        }
        String[] parts = value.split(":", 3);
        if (parts.length != 3) {
            return Optional.empty();
        }
        String handle = parts[1];
        Optional<Cached> k = load(handle);
        if (k.isEmpty()) {
            return Optional.empty();
        }
        try {
            byte[] body = Bytes.unb64(parts[2]);
            byte[] nonce = Arrays.copyOfRange(body, 0, NONCE_BYTES);
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(k.get().encKey(), "AES"), new GCMParameterSpec(TAG_BITS, nonce));
            c.updateAAD(aad(handle, column));
            byte[] pt = c.doFinal(body, NONCE_BYTES, body.length - NONCE_BYTES);
            return Optional.of(new String(pt, StandardCharsets.UTF_8));
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            throw new PurgelineException("value in column '" + column + "' failed to decrypt (tampered or wrong column)", e);
        }
    }

    /**
     * Deterministic token for join and group-by columns. Empty if there is no active consent.
     */
    public Optional<String> token(String principalId, String purposeId, String column, String value) {
        if (value == null) {
            return Optional.empty();
        }
        Optional<String> active = activeHandle(principalId, purposeId);
        if (active.isEmpty()) {
            return Optional.empty();
        }
        String handle = active.get();
        return load(handle).map(k -> {
            try {
                Mac mac = Mac.getInstance("HmacSHA256");
                mac.init(new SecretKeySpec(k.tokenKey(), "HmacSHA256"));
                mac.update(aad(handle, column));
                byte[] full = mac.doFinal(value.getBytes(StandardCharsets.UTF_8));
                return TOKEN_PREFIX + handle + ":" + Bytes.b64(Arrays.copyOf(full, TOKEN_BYTES));
            } catch (GeneralSecurityException e) {
                throw new PurgelineException("tokenisation failed", e);
            }
        });
    }

    /** The key handle inside a ciphertext or token, or empty. */
    public static Optional<String> handleOf(String value) {
        if (!isProtected(value)) {
            return Optional.empty();
        }
        String[] parts = value.split(":", 3);
        return parts.length == 3 ? Optional.of(parts[1]) : Optional.empty();
    }

    public static boolean isProtected(String value) {
        return value != null && (value.startsWith(CIPHER_PREFIX) || value.startsWith(TOKEN_PREFIX));
    }

    /**
     * Which key is active for this person and purpose. Hits are cached for the TTL so a busy
     * stream doesn't query the database per record; misses are not cached, so a fresh grant
     * works immediately.
     */
    private synchronized Optional<String> activeHandle(String principalId, String purposeId) {
        String cacheKey = principalId + "\u0000" + purposeId;
        ActiveHandle hit = activeCache.get(cacheKey);
        Instant now = clock.instant();
        if (hit != null && hit.loadedAt().plus(cacheTtl).isAfter(now)) {
            return Optional.of(hit.handle());
        }
        activeCache.remove(cacheKey);
        Optional<String> handle = keys.active(principalId, purposeId).map(ConsentKey::handle);
        handle.ifPresent(h -> activeCache.put(cacheKey, new ActiveHandle(h, now)));
        return handle;
    }

    /** Drops cached keys now, for example right after a shred in the same process. */
    public synchronized void invalidate(String handle) {
        activeCache.values().removeIf(a -> a.handle().equals(handle));
        Cached c = cache.remove(handle);
        if (c != null) {
            Arrays.fill(c.encKey(), (byte) 0);
            Arrays.fill(c.tokenKey(), (byte) 0);
        }
    }

    private synchronized Optional<Cached> load(String handle) {
        Cached hit = cache.get(handle);
        Instant now = clock.instant();
        if (hit != null && hit.loadedAt().plus(cacheTtl).isAfter(now)) {
            return Optional.of(hit);
        }
        invalidate(handle);
        Optional<byte[]> material = keys.material(handle);
        if (material.isEmpty()) {
            return Optional.empty();
        }
        byte[] dk = material.get();
        Cached fresh = new Cached(derive(dk, "pl-enc"), derive(dk, "pl-tok"), now);
        Arrays.fill(dk, (byte) 0);
        cache.put(handle, fresh);
        return Optional.of(fresh);
    }

    /** Separate sub-keys for encryption and tokens, derived from the one consent key. */
    private static byte[] derive(byte[] dataKey, String label) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(dataKey, "HmacSHA256"));
            return mac.doFinal(label.getBytes(StandardCharsets.UTF_8));
        } catch (GeneralSecurityException e) {
            throw new PurgelineException("key derivation failed", e);
        }
    }

    private static byte[] aad(String handle, String column) {
        return ("pl1|" + handle + "|" + column).getBytes(StandardCharsets.UTF_8);
    }
}
