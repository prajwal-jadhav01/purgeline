package io.github.prajwaljadhav01.purgeline;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

/**
 * The main entry point. Ties the key store, field cipher, audit log and certificate signer
 * together so every grant, withdrawal and expiry is logged the same way.
 *
 * <pre>{@code
 * Purgeline pl = Purgeline.builder(db, masterKey, signer).build();
 * pl.grant("patient-42", "care-coordination", null);
 * String stored = pl.cipher().encrypt("patient-42", "care-coordination", "diagnosis", "E11.9").orElseThrow();
 * ErasureCertificate cert = pl.withdraw("patient-42", "care-coordination", "prg_1a2b", "consent withdrawn");
 * pl.cipher().decrypt("diagnosis", stored);   // Optional.empty(): erased everywhere it was copied
 * }</pre>
 */
public final class Purgeline {

    private final KeyStore keys;
    private final FieldCipher cipher;
    private final AuditLog audit;
    private final CertificateSigner signer;
    private final Clock clock;

    private Purgeline(KeyStore keys, FieldCipher cipher, AuditLog audit, CertificateSigner signer, Clock clock) {
        this.keys = keys;
        this.cipher = cipher;
        this.audit = audit;
        this.signer = signer;
        this.clock = clock;
    }

    public static Builder builder(ConnectionFactory db, MasterKey master, CertificateSigner signer) {
        return new Builder(db, master, signer);
    }

    public KeyStore keys() {
        return keys;
    }

    public FieldCipher cipher() {
        return cipher;
    }

    public AuditLog audit() {
        return audit;
    }

    /** Consent given (or renewed). {@code eraseAt} may be null for "until withdrawn". */
    public ConsentKey grant(String principalId, String purposeId, Instant eraseAt) {
        ConsentKey k = keys.grant(principalId, purposeId, eraseAt);
        audit.append("GRANT", principalId, purposeId, "handle=" + k.handle() + (eraseAt == null ? "" : " eraseAt=" + eraseAt));
        return k;
    }

    /**
     * Consent withdrawn for one purpose, or an erasure request for every purpose when
     * {@code purposeId} is null. Destroys the keys and returns a signed certificate.
     */
    public ErasureCertificate withdraw(String principalId, String purposeId, String requestId, String reason) {
        ShredResult r = keys.shred(principalId, purposeId, reason);
        r.shredded().forEach(k -> cipher.invalidate(k.handle()));
        AuditLog.Entry e = audit.append(r.shredded().isEmpty() && !r.onHold().isEmpty() ? "SHRED_BLOCKED_HOLD" : "SHRED",
                principalId, purposeId, summary(requestId, reason, r));
        return certify(requestId, principalId, purposeId, reason, r, e.seq());
    }

    /**
     * Shreds every key whose erase time has passed. Run it on a schedule (for example every
     * few minutes). Returns one certificate per person affected.
     */
    public List<ErasureCertificate> expireDue() {
        ShredResult r = keys.expireDue();
        r.shredded().forEach(k -> cipher.invalidate(k.handle()));
        return r.shredded().stream().map(k -> {
            ShredResult one = new ShredResult(List.of(k), List.of());
            AuditLog.Entry e = audit.append("EXPIRE", k.principalId(), k.purposeId(), summary(null, "erase time reached", one));
            return certify(null, k.principalId(), k.purposeId(), "erase time reached", one, e.seq());
        }).toList();
    }

    /** Keys due for erasure inside the window: send the DPDP Rule 8 48-hour notice for these. */
    public List<ConsentKey> dueForNotice() {
        return keys.dueWithin(Duration.ofHours(48));
    }

    public void placeLegalHold(String principalId, String reason) {
        keys.placeLegalHold(principalId, reason);
        audit.append("HOLD_PLACED", principalId, null, reason);
    }

    public void liftLegalHold(String principalId) {
        keys.liftLegalHold(principalId);
        audit.append("HOLD_LIFTED", principalId, null, null);
    }

    public String signerPublicKey() {
        return signer.publicKeyBase64();
    }

    private ErasureCertificate certify(String requestId, String principalId, String purposeId, String reason,
                                       ShredResult r, long seq) {
        ErasureCertificate unsigned = new ErasureCertificate(requestId, principalId, purposeId, reason,
                clock.instant(),
                r.shredded().stream().map(ConsentKey::handle).toList(),
                r.onHold().stream().map(ConsentKey::handle).toList(),
                seq, signer.keyId(), null);
        return signer.sign(unsigned);
    }

    private static String summary(String requestId, String reason, ShredResult r) {
        return "request=" + Optional.ofNullable(requestId).orElse("-")
                + " reason=" + reason
                + " shredded=" + r.shredded().stream().map(ConsentKey::handle).toList()
                + " onHold=" + r.onHold().stream().map(ConsentKey::handle).toList();
    }

    public static final class Builder {
        private final ConnectionFactory db;
        private final MasterKey master;
        private final CertificateSigner signer;
        private Clock clock = Clock.systemUTC();
        private Duration cacheTtl = Duration.ofSeconds(30);
        private boolean installSchema = true;

        private Builder(ConnectionFactory db, MasterKey master, CertificateSigner signer) {
            this.db = db;
            this.master = master;
            this.signer = signer;
        }

        public Builder clock(Clock clock) {
            this.clock = clock;
            return this;
        }

        public Builder keyCacheTtl(Duration ttl) {
            this.cacheTtl = ttl;
            return this;
        }

        /** Set false if your migrations tool owns the schema. */
        public Builder installSchema(boolean install) {
            this.installSchema = install;
            return this;
        }

        public Purgeline build() {
            if (installSchema) {
                Schema.install(db);
            }
            KeyStore keys = new KeyStore(db, master, clock);
            return new Purgeline(keys, new FieldCipher(keys, cacheTtl, clock), new AuditLog(db, clock), signer, clock);
        }
    }
}
