package io.github.prajwaljadhav01.purgeline;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.Statement;
import java.time.Duration;
import java.time.Instant;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class AuditLogTest {

    private TestSupport.MutableClock clock;
    private ConnectionFactory db;
    private AuditLog log;

    @BeforeEach
    void setUp() {
        clock = new TestSupport.MutableClock(Instant.parse("2027-01-01T00:00:00Z"));
        db = TestSupport.freshDb();
        log = new AuditLog(db, clock);
    }

    @Test
    void chainVerifies() {
        log.append("GRANT", "p1", "care", null);
        log.append("SHRED", "p1", "care", "withdrawn");
        AuditLog.Verification v = log.verify();
        assertTrue(v.intact());
        assertEquals(2, v.entriesChecked());
    }

    @Test
    void editingARowIsDetected() throws Exception {
        log.append("GRANT", "p1", "care", null);
        log.append("SHRED", "p1", "care", "withdrawn");
        log.append("GRANT", "p2", "care", null);
        try (Connection c = db.open(); Statement st = c.createStatement()) {
            st.executeUpdate("UPDATE pl_audit SET detail = 'nothing to see' WHERE seq = 2");
        }
        AuditLog.Verification v = log.verify();
        assertFalse(v.intact());
        assertEquals(2L, v.firstBrokenSeq());
    }

    @Test
    void deletingARowInTheMiddleIsDetected() throws Exception {
        log.append("GRANT", "p1", "care", null);
        log.append("SHRED", "p1", "care", "withdrawn");
        log.append("GRANT", "p2", "care", null);
        try (Connection c = db.open(); Statement st = c.createStatement()) {
            st.executeUpdate("DELETE FROM pl_audit WHERE seq = 2");
        }
        assertFalse(log.verify().intact());
    }

    @Test
    void refusesToPurgeLogsYoungerThanAYear() {
        log.append("GRANT", "p1", "care", null);
        assertThrows(IllegalArgumentException.class, () -> log.purgeBefore(clock.instant()));
    }

    @Test
    void purgingOldLogsKeepsTheRestVerifiable() {
        log.append("GRANT", "p1", "care", null);
        clock.advance(Duration.ofDays(400));
        log.append("SHRED", "p1", "care", "withdrawn");
        log.append("GRANT", "p2", "care", null);

        int deleted = log.purgeBefore(clock.instant().minus(Duration.ofDays(366)));
        assertEquals(1, deleted);
        assertTrue(log.verify().intact());
        assertEquals(2, log.entries().size());
    }
}
