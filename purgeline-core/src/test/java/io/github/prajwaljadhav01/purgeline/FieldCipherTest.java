package io.github.prajwaljadhav01.purgeline;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class FieldCipherTest {

    private TestSupport.MutableClock clock;
    private KeyStore keys;
    private FieldCipher cipher;

    @BeforeEach
    void setUp() {
        clock = new TestSupport.MutableClock(Instant.parse("2027-01-01T00:00:00Z"));
        keys = new KeyStore(TestSupport.freshDb(), MasterKey.generate(), clock);
        cipher = new FieldCipher(keys, Duration.ofSeconds(30), clock);
    }

    @Test
    void roundTripsAValue() {
        keys.grant("patient-42", "care", null);
        String stored = cipher.encrypt("patient-42", "care", "diagnosis", "E11.9 type 2 diabetes").orElseThrow();

        assertTrue(stored.startsWith("pl1:"));
        assertFalse(stored.contains("patient-42"), "ciphertext must not reveal who it belongs to");
        assertEquals(Optional.of("E11.9 type 2 diabetes"), cipher.decrypt("diagnosis", stored));
    }

    @Test
    void refusesToEncryptWithoutConsent() {
        assertEquals(Optional.empty(), cipher.encrypt("patient-42", "care", "diagnosis", "E11.9"));
        keys.grant("patient-42", "care", null);
        assertEquals(Optional.empty(), cipher.encrypt("patient-42", "research", "diagnosis", "E11.9"),
                "consent for one purpose does not cover another");
    }

    @Test
    void shreddedKeyMakesEveryCopyUnreadable() {
        keys.grant("patient-42", "care", null);
        String copyInKafka = cipher.encrypt("patient-42", "care", "diagnosis", "E11.9").orElseThrow();
        String copyInPinot = copyInKafka;

        keys.shred("patient-42", "care", "consent withdrawn");
        cipher.invalidate(FieldCipher.handleOf(copyInKafka).orElseThrow());

        assertEquals(Optional.empty(), cipher.decrypt("diagnosis", copyInKafka));
        assertEquals(Optional.empty(), cipher.decrypt("diagnosis", copyInPinot));
    }

    @Test
    void cachedKeyStopsWorkingAfterTheTtl() {
        keys.grant("patient-42", "care", null);
        String stored = cipher.encrypt("patient-42", "care", "diagnosis", "E11.9").orElseThrow();

        // A shred from another process: this cipher's cache is not told.
        keys.shred("patient-42", "care", "withdrawn elsewhere");
        assertTrue(cipher.decrypt("diagnosis", stored).isPresent(), "inside the cache TTL the old key is still cached");

        clock.advance(Duration.ofSeconds(31));
        assertEquals(Optional.empty(), cipher.decrypt("diagnosis", stored));
    }

    @Test
    void encryptAfterAnOutsideShredStopsOnceTheTtlPasses() {
        keys.grant("patient-42", "care", null);
        cipher.encrypt("patient-42", "care", "diagnosis", "E11.9").orElseThrow();
        keys.shred("patient-42", "care", "withdrawn elsewhere");

        clock.advance(Duration.ofSeconds(31));
        assertEquals(Optional.empty(), cipher.encrypt("patient-42", "care", "diagnosis", "E11.9"),
                "no consent any more, so nothing gets written");
    }

    @Test
    void otherPeopleAreNotAffectedByAShred() {
        keys.grant("patient-42", "care", null);
        keys.grant("patient-43", "care", null);
        String a = cipher.encrypt("patient-42", "care", "name", "Asha").orElseThrow();
        String b = cipher.encrypt("patient-43", "care", "name", "Ravi").orElseThrow();

        keys.shred("patient-42", null, "erasure request");
        cipher.invalidate(FieldCipher.handleOf(a).orElseThrow());

        assertEquals(Optional.empty(), cipher.decrypt("name", a));
        assertEquals(Optional.of("Ravi"), cipher.decrypt("name", b));
    }

    @Test
    void valueMovedToAnotherColumnDoesNotDecrypt() {
        keys.grant("patient-42", "care", null);
        String stored = cipher.encrypt("patient-42", "care", "diagnosis", "E11.9").orElseThrow();
        assertThrows(PurgelineException.class, () -> cipher.decrypt("notes", stored));
    }

    @Test
    void tamperedValueIsRejected() {
        keys.grant("patient-42", "care", null);
        String stored = cipher.encrypt("patient-42", "care", "diagnosis", "E11.9").orElseThrow();
        char last = stored.charAt(stored.length() - 2);
        String tampered = stored.substring(0, stored.length() - 2) + (last == 'A' ? 'B' : 'A') + stored.charAt(stored.length() - 1);
        assertThrows(PurgelineException.class, () -> cipher.decrypt("diagnosis", tampered));
    }

    @Test
    void encryptingTwiceIsANoOp() {
        keys.grant("patient-42", "care", null);
        String once = cipher.encrypt("patient-42", "care", "diagnosis", "E11.9").orElseThrow();
        assertEquals(once, cipher.encrypt("patient-42", "care", "diagnosis", once).orElseThrow());
    }

    @Test
    void tokensAreStablePerPersonButDifferAcrossPeopleAndGrants() {
        keys.grant("patient-42", "care", null);
        keys.grant("patient-43", "care", null);

        String t1 = cipher.token("patient-42", "care", "abha", "91-1234-5678-9012").orElseThrow();
        String t2 = cipher.token("patient-42", "care", "abha", "91-1234-5678-9012").orElseThrow();
        String other = cipher.token("patient-43", "care", "abha", "91-1234-5678-9012").orElseThrow();
        assertEquals(t1, t2, "same person, same value: same token, so GROUP BY works");
        assertNotEquals(t1, other);

        keys.shred("patient-42", "care", "withdrawn");
        cipher.invalidate(FieldCipher.handleOf(t1).orElseThrow());
        keys.grant("patient-42", "care", null);
        String afterRegrant = cipher.token("patient-42", "care", "abha", "91-1234-5678-9012").orElseThrow();
        assertNotEquals(t1, afterRegrant, "a new grant must not link back to data from the old one");
    }
}
