package io.github.prajwaljadhav01.purgeline.flink;

import java.util.Objects;

/**
 * A consent change, as a Flink POJO. Map your consent system's events into this: TSI DPDP CMS
 * webhooks, ABDM consent notifications, or your own consent table's CDC stream.
 */
public class ConsentEvent {

    public enum Type { GRANTED, WITHDRAWN, EXPIRED }

    public String principalId;
    public String purposeId;
    public Type type;
    /** When this consent must stop (ABDM {@code dataEraseAt}, retention end), epoch millis; null = until withdrawn. */
    public Long eraseAtMillis;

    public ConsentEvent() {}

    public ConsentEvent(String principalId, String purposeId, Type type, Long eraseAtMillis) {
        this.principalId = principalId;
        this.purposeId = purposeId;
        this.type = type;
        this.eraseAtMillis = eraseAtMillis;
    }

    public static ConsentEvent granted(String principalId, String purposeId) {
        return new ConsentEvent(principalId, purposeId, Type.GRANTED, null);
    }

    public static ConsentEvent grantedUntil(String principalId, String purposeId, long eraseAtMillis) {
        return new ConsentEvent(principalId, purposeId, Type.GRANTED, eraseAtMillis);
    }

    public static ConsentEvent withdrawn(String principalId, String purposeId) {
        return new ConsentEvent(principalId, purposeId, Type.WITHDRAWN, null);
    }

    @Override
    public boolean equals(Object o) {
        if (!(o instanceof ConsentEvent e)) {
            return false;
        }
        return Objects.equals(principalId, e.principalId) && Objects.equals(purposeId, e.purposeId)
                && type == e.type && Objects.equals(eraseAtMillis, e.eraseAtMillis);
    }

    @Override
    public int hashCode() {
        return Objects.hash(principalId, purposeId, type, eraseAtMillis);
    }

    @Override
    public String toString() {
        return "ConsentEvent{" + principalId + ", " + purposeId + ", " + type
                + (eraseAtMillis == null ? "" : ", eraseAt=" + eraseAtMillis) + "}";
    }
}
