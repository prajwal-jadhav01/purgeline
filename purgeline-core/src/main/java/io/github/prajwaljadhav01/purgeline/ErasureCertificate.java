package io.github.prajwaljadhav01.purgeline;

import com.fasterxml.jackson.annotation.JsonPropertyOrder;
import java.time.Instant;
import java.util.List;

/**
 * Signed proof that a person's consent keys were destroyed. Send it back to your consent
 * management system as the purge confirmation, and keep it with your DPDP records.
 *
 * @param requestId      your purge / erasure request id (for example a TSI DPDP CMS purge id)
 * @param keysShredded   handles destroyed in this erasure
 * @param keysOnHold     handles kept because of a legal hold
 * @param auditSeq       audit log entry that records this erasure
 * @param signature      Ed25519 signature over every other field, base64url
 */
@JsonPropertyOrder(alphabetic = true)
public record ErasureCertificate(
        String requestId,
        String principalId,
        String purposeId,
        String reason,
        Instant erasedAt,
        List<String> keysShredded,
        List<String> keysOnHold,
        long auditSeq,
        String signerKeyId,
        String signature) {

    ErasureCertificate withSignature(String sig) {
        return new ErasureCertificate(requestId, principalId, purposeId, reason, erasedAt, keysShredded, keysOnHold,
                auditSeq, signerKeyId, sig);
    }

    ErasureCertificate unsigned() {
        return withSignature(null);
    }
}
