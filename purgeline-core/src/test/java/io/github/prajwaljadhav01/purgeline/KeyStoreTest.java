package io.github.prajwaljadhav01.purgeline;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class KeyStoreTest {

    private TestSupport.MutableClock clock;
    private ConnectionFactory db;
    private KeyStore keys;

    @BeforeEach
    void setUp() {
        clock = new TestSupport.MutableClock(Instant.parse("2027-01-01T00:00:00Z"));
        db = TestSupport.freshDb();
        keys = new KeyStore(db, MasterKey.generate(), clock);
    }

    @Test
    void oneActiveKeyPerPersonAndPurpose() {
        ConsentKey a = keys.grant("p1", "care", null);
        ConsentKey b = keys.grant("p1", "care", Instant.parse("2027-06-01T00:00:00Z"));
        assertEquals(a.handle(), b.handle());
        assertEquals(Instant.parse("2027-06-01T00:00:00Z"), b.eraseAt());
    }

    @Test
    void regrantAfterWithdrawalGetsANewKeyAndTheOldOneStaysDead() {
        ConsentKey first = keys.grant("p1", "care", null);
        keys.shred("p1", "care", "withdrawn");
        ConsentKey second = keys.grant("p1", "care", null);

        assertNotEquals(first.handle(), second.handle());
        assertTrue(keys.material(first.handle()).isEmpty());
        assertEquals(ConsentKey.State.SHREDDED, keys.byHandle(first.handle()).orElseThrow().state());
        assertEquals(2, keys.keysOf("p1").size());
    }

    @Test
    void legalHoldBlocksShredUntilLifted() {
        keys.grant("p1", "care", null);
        keys.placeLegalHold("p1", "court order 17/2027");

        ShredResult blocked = keys.shred("p1", null, "erasure request");
        assertEquals(0, blocked.shredded().size());
        assertEquals(1, blocked.onHold().size());

        keys.liftLegalHold("p1");
        assertEquals(1, keys.shred("p1", null, "erasure request").shredded().size());
    }

    @Test
    void expiresKeysWhenTheirEraseTimeArrives() {
        keys.grant("p1", "care", Instant.parse("2027-01-10T00:00:00Z"));
        keys.grant("p2", "care", Instant.parse("2027-03-01T00:00:00Z"));
        keys.grant("p3", "care", null);

        assertTrue(keys.expireDue().isEmpty());
        clock.advance(Duration.ofDays(10));
        List<ConsentKey> gone = keys.expireDue().shredded();
        assertEquals(1, gone.size());
        assertEquals("p1", gone.get(0).principalId());
    }

    @Test
    void listsKeysDueInsideTheNoticeWindow() {
        keys.grant("soon", "care", Instant.parse("2027-01-02T12:00:00Z"));
        keys.grant("later", "care", Instant.parse("2027-01-05T00:00:00Z"));
        List<ConsentKey> due = keys.dueWithin(Duration.ofHours(48));
        assertEquals(List.of("soon"), due.stream().map(ConsentKey::principalId).toList());
    }

    @Test
    void wrongMasterKeyCannotReadKeys() {
        ConsentKey k = keys.grant("p1", "care", null);
        KeyStore stolen = new KeyStore(db, MasterKey.generate(), clock);
        assertThrows(PurgelineException.class, () -> stolen.material(k.handle()));
    }

    @Test
    void masterKeySurvivesARoundTripThroughBase64() {
        MasterKey m = MasterKey.generate();
        KeyStore a = new KeyStore(db, m, clock);
        ConsentKey k = a.grant("p1", "care", null);
        KeyStore b = new KeyStore(db, MasterKey.fromBase64(m.toBase64()), clock);
        assertTrue(b.material(k.handle()).isPresent());
    }
}
