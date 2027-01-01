package io.github.prajwaljadhav01.purgeline;

import java.time.Instant;

/**
 * Metadata for one consent key: one person, one purpose, one grant. Never carries
 * key material.
 *
 * @param handle     random id written into every ciphertext made with this key
 * @param principalId the data principal (use an opaque id, not an email or phone)
 * @param purposeId  the purpose the person consented to, or an ABDM consent artefact id
 * @param state      ACTIVE or SHREDDED
 * @param eraseAt    when the key is due to be shredded, or null for "until withdrawn"
 */
public record ConsentKey(
        String handle,
        String principalId,
        String purposeId,
        State state,
        Instant createdAt,
        Instant eraseAt,
        Instant shreddedAt) {

    public enum State { ACTIVE, SHREDDED }
}
