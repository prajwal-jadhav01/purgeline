package io.github.prajwaljadhav01.purgeline;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;

/**
 * Tamper-evident log of grants, shreds, expiries and holds.
 *
 * <p>Each entry's hash covers the previous entry's hash, so editing or deleting a row in the
 * middle is detected by {@link #verify()}. DPDP Rule 8 asks for logs to be kept for at least
 * one year, so {@link #purgeBefore(Instant)} refuses to delete anything newer than that.
 *
 * <p>Appends are serialised inside this process. Run one writer per database, or the
 * primary key on {@code seq} will reject the second writer's entry rather than fork the chain.
 */
public final class AuditLog {

    /** DPDP Rules 2025, Rule 8: keep logs for at least one year. */
    public static final Duration MIN_RETENTION = Duration.ofDays(365);

    static final String GENESIS = "0".repeat(64);

    private final ConnectionFactory db;
    private final Clock clock;

    public AuditLog(ConnectionFactory db, Clock clock) {
        this.db = db;
        this.clock = clock;
    }

    public AuditLog(ConnectionFactory db) {
        this(db, Clock.systemUTC());
    }

    public record Entry(long seq, Instant at, String action, String principalId, String purposeId,
                        String detail, String prevHash, String hash) {}

    public record Verification(boolean intact, long entriesChecked, Long firstBrokenSeq) {}

    public synchronized Entry append(String action, String principalId, String purposeId, String detail) {
        try (Connection c = db.open()) {
            long seq = 1;
            String prev = GENESIS;
            try (PreparedStatement ps = c.prepareStatement("SELECT seq, hash FROM pl_audit ORDER BY seq DESC FETCH FIRST 1 ROWS ONLY");
                 ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    seq = rs.getLong(1) + 1;
                    prev = rs.getString(2);
                }
            }
            // Truncate to microseconds: that is what PostgreSQL stores, and the hash must match on re-read.
            Instant at = clock.instant().truncatedTo(ChronoUnit.MICROS);
            String hash = hash(seq, at, action, principalId, purposeId, detail, prev);
            try (PreparedStatement ps = c.prepareStatement(
                    "INSERT INTO pl_audit (seq, at, action, principal_id, purpose_id, detail, prev_hash, hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")) {
                KeyStore.bind(ps, seq, KeyStore.ts(at), action, principalId, purposeId, detail, prev, hash);
                ps.executeUpdate();
            }
            return new Entry(seq, at, action, principalId, purposeId, detail, prev, hash);
        } catch (SQLException e) {
            throw new PurgelineException("could not write audit entry", e);
        }
    }

    public List<Entry> entries() {
        try (Connection c = db.open();
             PreparedStatement ps = c.prepareStatement("SELECT * FROM pl_audit ORDER BY seq");
             ResultSet rs = ps.executeQuery()) {
            List<Entry> out = new ArrayList<>();
            while (rs.next()) {
                out.add(new Entry(rs.getLong("seq"), KeyStore.instant(rs.getTimestamp("at")), rs.getString("action"),
                        rs.getString("principal_id"), rs.getString("purpose_id"), rs.getString("detail"),
                        rs.getString("prev_hash"), rs.getString("hash")));
            }
            return out;
        } catch (SQLException e) {
            throw new PurgelineException("could not read audit log", e);
        }
    }

    /**
     * Recomputes the chain. After a lawful purge of old entries, checking starts from the
     * oldest remaining entry and trusts its stored previous hash as the anchor.
     */
    public Verification verify() {
        List<Entry> all = entries();
        String expectedPrev = null;
        long expectedSeq = -1;
        for (Entry e : all) {
            boolean linkOk = expectedPrev == null || (e.prevHash().equals(expectedPrev) && e.seq() == expectedSeq);
            String recomputed = hash(e.seq(), e.at(), e.action(), e.principalId(), e.purposeId(), e.detail(), e.prevHash());
            if (!linkOk || !recomputed.equals(e.hash())) {
                return new Verification(false, all.size(), e.seq());
            }
            expectedPrev = e.hash();
            expectedSeq = e.seq() + 1;
        }
        return new Verification(true, all.size(), null);
    }

    /**
     * Deletes entries older than {@code cutoff}. Refuses a cutoff inside the one-year minimum.
     *
     * @return number of entries deleted
     */
    public synchronized int purgeBefore(Instant cutoff) {
        Instant floor = clock.instant().minus(MIN_RETENTION);
        if (cutoff.isAfter(floor)) {
            throw new IllegalArgumentException("DPDP Rule 8 needs logs kept for at least a year; earliest allowed cutoff is " + floor);
        }
        try (Connection c = db.open(); PreparedStatement ps = c.prepareStatement("DELETE FROM pl_audit WHERE at < ?")) {
            ps.setObject(1, KeyStore.ts(cutoff));
            return ps.executeUpdate();
        } catch (SQLException e) {
            throw new PurgelineException("could not purge audit log", e);
        }
    }

    static String hash(long seq, Instant at, String action, String principalId, String purposeId, String detail, String prev) {
        String canonical = String.join("\u001f",
                Long.toString(seq), at.toString(), action, nz(principalId), nz(purposeId), nz(detail), prev);
        return Bytes.sha256Hex(canonical);
    }

    private static String nz(String s) {
        return s == null ? "" : s;
    }
}
