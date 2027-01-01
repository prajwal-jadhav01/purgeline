package io.github.prajwaljadhav01.purgeline;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/**
 * Consent keys in a JDBC database (PostgreSQL in production).
 *
 * <p>Rules it enforces:
 * <ul>
 *   <li>At most one ACTIVE key per (principal, purpose). A new grant after a withdrawal
 *       gets a brand new key, so data from the old grant stays unreadable.</li>
 *   <li>Shredding sets the key material to NULL and keeps a tombstone row. The handle is
 *       never reused.</li>
 *   <li>Principals under a legal hold can't be shredded or expired until the hold is lifted.</li>
 * </ul>
 *
 * <p>Important: backups of this table are copies of the keys. Keep keystore backups on a
 * short retention, or a shredded person can be brought back from a restore.
 */
public final class KeyStore {

    private static final int HANDLE_BYTES = 16;
    private static final int KEY_BYTES = 32;

    private final ConnectionFactory db;
    private final MasterKey master;
    private final Clock clock;

    public KeyStore(ConnectionFactory db, MasterKey master, Clock clock) {
        this.db = db;
        this.master = master;
        this.clock = clock;
    }

    public KeyStore(ConnectionFactory db, MasterKey master) {
        this(db, master, Clock.systemUTC());
    }

    /**
     * Records a consent grant. Creates a key if the person has no active key for this
     * purpose; otherwise updates its erase time (consent renewed or changed).
     */
    public synchronized ConsentKey grant(String principalId, String purposeId, Instant eraseAt) {
        requireId(principalId, "principalId");
        requireId(purposeId, "purposeId");
        Optional<ConsentKey> existing = active(principalId, purposeId);
        if (existing.isPresent()) {
            String handle = existing.get().handle();
            exec("UPDATE pl_keys SET erase_at = ? WHERE handle = ?", ts(eraseAt), handle);
            return byHandle(handle).orElseThrow();
        }
        String handle = Bytes.hex(Bytes.random(HANDLE_BYTES));
        byte[] dataKey = Bytes.random(KEY_BYTES);
        Instant now = clock.instant();
        exec("INSERT INTO pl_keys (handle, principal_id, purpose_id, wrapped_key, state, created_at, erase_at) "
                        + "VALUES (?, ?, ?, ?, 'ACTIVE', ?, ?)",
                handle, principalId, purposeId, master.wrap(handle, dataKey), ts(now), ts(eraseAt));
        java.util.Arrays.fill(dataKey, (byte) 0);
        return byHandle(handle).orElseThrow();
    }

    /** The active key for this person and purpose, if they currently have consent. */
    public Optional<ConsentKey> active(String principalId, String purposeId) {
        List<ConsentKey> rows = query("SELECT * FROM pl_keys WHERE principal_id = ? AND purpose_id = ? AND state = 'ACTIVE'",
                principalId, purposeId);
        return rows.stream().findFirst();
    }

    public Optional<ConsentKey> byHandle(String handle) {
        return query("SELECT * FROM pl_keys WHERE handle = ?", handle).stream().findFirst();
    }

    /** All keys (active and shredded) for a person, oldest first. */
    public List<ConsentKey> keysOf(String principalId) {
        return query("SELECT * FROM pl_keys WHERE principal_id = ? ORDER BY created_at, handle", principalId);
    }

    /** Raw key material for a handle, or empty if the key was shredded or never existed. */
    Optional<byte[]> material(String handle) {
        try (Connection c = db.open();
             PreparedStatement ps = c.prepareStatement("SELECT wrapped_key FROM pl_keys WHERE handle = ? AND state = 'ACTIVE'")) {
            ps.setString(1, handle);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next() || rs.getString(1) == null) {
                    return Optional.empty();
                }
                return Optional.of(master.unwrap(handle, rs.getString(1)));
            }
        } catch (SQLException e) {
            throw new PurgelineException("could not read key " + handle, e);
        }
    }

    /**
     * Destroys a person's key for one purpose, or for every purpose if {@code purposeId}
     * is null. Keys of a person under legal hold are reported in {@link ShredResult#onHold()}
     * and left alone.
     */
    public synchronized ShredResult shred(String principalId, String purposeId, String reason) {
        requireId(principalId, "principalId");
        List<ConsentKey> targets = purposeId == null
                ? query("SELECT * FROM pl_keys WHERE principal_id = ? AND state = 'ACTIVE'", principalId)
                : query("SELECT * FROM pl_keys WHERE principal_id = ? AND purpose_id = ? AND state = 'ACTIVE'",
                        principalId, purposeId);
        return destroy(targets, reason);
    }

    /** Shreds every active key whose erase time has passed (consent expiry, purpose fulfilled). */
    public synchronized ShredResult expireDue() {
        List<ConsentKey> due = query("SELECT * FROM pl_keys WHERE state = 'ACTIVE' AND erase_at IS NOT NULL AND erase_at <= ?",
                ts(clock.instant()));
        return destroy(due, "erase time reached");
    }

    /**
     * Active keys due to be erased within {@code window}. DPDP Rule 8 asks for notice to the
     * person at least 48 hours before erasure, so run this with 48 hours and notify.
     */
    public List<ConsentKey> dueWithin(Duration window) {
        Instant now = clock.instant();
        return query("SELECT * FROM pl_keys WHERE state = 'ACTIVE' AND erase_at IS NOT NULL AND erase_at > ? AND erase_at <= ? "
                        + "ORDER BY erase_at", ts(now), ts(now.plus(window)));
    }

    public synchronized void placeLegalHold(String principalId, String reason) {
        requireId(principalId, "principalId");
        if (isOnHold(principalId)) {
            return;
        }
        exec("INSERT INTO pl_legal_holds (principal_id, reason, placed_at) VALUES (?, ?, ?)",
                principalId, reason, ts(clock.instant()));
    }

    public synchronized void liftLegalHold(String principalId) {
        exec("DELETE FROM pl_legal_holds WHERE principal_id = ?", principalId);
    }

    public boolean isOnHold(String principalId) {
        try (Connection c = db.open();
             PreparedStatement ps = c.prepareStatement("SELECT 1 FROM pl_legal_holds WHERE principal_id = ?")) {
            ps.setString(1, principalId);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next();
            }
        } catch (SQLException e) {
            throw new PurgelineException("could not check legal hold", e);
        }
    }

    private ShredResult destroy(List<ConsentKey> targets, String reason) {
        List<ConsentKey> shredded = new ArrayList<>();
        List<ConsentKey> held = new ArrayList<>();
        Instant now = clock.instant();
        for (ConsentKey k : targets) {
            if (isOnHold(k.principalId())) {
                held.add(k);
                continue;
            }
            exec("UPDATE pl_keys SET wrapped_key = NULL, state = 'SHREDDED', shredded_at = ?, shred_reason = ? "
                    + "WHERE handle = ? AND state = 'ACTIVE'", ts(now), reason, k.handle());
            shredded.add(byHandle(k.handle()).orElseThrow());
        }
        return new ShredResult(List.copyOf(shredded), List.copyOf(held));
    }

    private List<ConsentKey> query(String sql, Object... args) {
        try (Connection c = db.open(); PreparedStatement ps = c.prepareStatement(sql)) {
            bind(ps, args);
            try (ResultSet rs = ps.executeQuery()) {
                List<ConsentKey> out = new ArrayList<>();
                while (rs.next()) {
                    out.add(new ConsentKey(
                            rs.getString("handle"),
                            rs.getString("principal_id"),
                            rs.getString("purpose_id"),
                            ConsentKey.State.valueOf(rs.getString("state")),
                            instant(rs.getTimestamp("created_at")),
                            instant(rs.getTimestamp("erase_at")),
                            instant(rs.getTimestamp("shredded_at"))));
                }
                return out;
            }
        } catch (SQLException e) {
            throw new PurgelineException("key store query failed", e);
        }
    }

    private void exec(String sql, Object... args) {
        try (Connection c = db.open(); PreparedStatement ps = c.prepareStatement(sql)) {
            bind(ps, args);
            ps.executeUpdate();
        } catch (SQLException e) {
            throw new PurgelineException("key store update failed", e);
        }
    }

    static void bind(PreparedStatement ps, Object... args) throws SQLException {
        for (int i = 0; i < args.length; i++) {
            ps.setObject(i + 1, args[i]);
        }
    }

    static Timestamp ts(Instant i) {
        return i == null ? null : Timestamp.from(i);
    }

    static Instant instant(Timestamp t) {
        return t == null ? null : t.toInstant();
    }

    private static void requireId(String value, String name) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(name + " is required");
        }
    }
}
