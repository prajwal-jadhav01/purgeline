package io.github.prajwaljadhav01.purgeline;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class PurgelineTest {

    private TestSupport.MutableClock clock;
    private CertificateSigner signer;
    private Purgeline pl;

    @BeforeEach
    void setUp() {
        clock = new TestSupport.MutableClock(Instant.parse("2027-01-01T00:00:00Z"));
        signer = CertificateSigner.generate();
        pl = Purgeline.builder(TestSupport.freshDb(), MasterKey.generate(), signer).clock(clock).build();
    }

    @Test
    void withdrawalErasesDataAndProducesAVerifiableCertificate() {
        pl.grant("patient-42", "care", null);
        pl.grant("patient-42", "research", null);
        String care = pl.cipher().encrypt("patient-42", "care", "diagnosis", "E11.9").orElseThrow();
        String research = pl.cipher().encrypt("patient-42", "research", "diagnosis", "E11.9").orElseThrow();

        ErasureCertificate cert = pl.withdraw("patient-42", "research", "prg_1a2b3c4d", "consent withdrawn");

        assertEquals(Optional.empty(), pl.cipher().decrypt("diagnosis", research));
        assertEquals(Optional.of("E11.9"), pl.cipher().decrypt("diagnosis", care), "other purposes keep working");
        assertEquals(1, cert.keysShredded().size());
        assertTrue(CertificateSigner.verify(cert, pl.signerPublicKey()));

        String json = CertificateSigner.toJson(cert);
        assertTrue(CertificateSigner.verify(CertificateSigner.fromJson(json), pl.signerPublicKey()), "survives JSON round trip");
        assertTrue(pl.audit().verify().intact());
    }

    @Test
    void editedCertificateFailsVerification() {
        pl.grant("patient-42", "care", null);
        ErasureCertificate cert = pl.withdraw("patient-42", null, "prg_1", "erasure request");
        ErasureCertificate forged = new ErasureCertificate(cert.requestId(), "patient-99", cert.purposeId(), cert.reason(),
                cert.erasedAt(), cert.keysShredded(), cert.keysOnHold(), cert.auditSeq(), cert.signerKeyId(), cert.signature());
        assertFalse(CertificateSigner.verify(forged, pl.signerPublicKey()));
    }

    @Test
    void legalHoldShowsUpOnTheCertificate() {
        pl.grant("patient-42", "care", null);
        pl.placeLegalHold("patient-42", "litigation");
        ErasureCertificate cert = pl.withdraw("patient-42", null, "prg_2", "erasure request");
        assertEquals(0, cert.keysShredded().size());
        assertEquals(1, cert.keysOnHold().size());
        assertEquals("SHRED_BLOCKED_HOLD", pl.audit().entries().get(pl.audit().entries().size() - 1).action());
    }

    @Test
    void abdmStyleConsentExpiresOnItsEraseTime() {
        Instant dataEraseAt = Instant.parse("2027-01-31T00:00:00Z");
        pl.grant("abha-91-1234", "consent-artefact-7f3e", dataEraseAt);
        String stored = pl.cipher().encrypt("abha-91-1234", "consent-artefact-7f3e", "report", "HbA1c 7.2%").orElseThrow();

        clock.advance(Duration.ofDays(28));
        assertEquals(1, pl.dueForNotice().size(), "inside 48h of erasure: time to notify the person");

        clock.advance(Duration.ofDays(3));
        List<ErasureCertificate> certs = pl.expireDue();
        assertEquals(1, certs.size());
        assertEquals(Optional.empty(), pl.cipher().decrypt("report", stored));
    }
}
