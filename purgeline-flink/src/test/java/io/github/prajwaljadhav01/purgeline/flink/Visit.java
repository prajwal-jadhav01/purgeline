package io.github.prajwaljadhav01.purgeline.flink;

import java.util.Objects;

/** Test record: a hospital visit. */
public class Visit {
    public String patientId;
    public String purpose;
    public String diagnosis;

    public Visit() {}

    public Visit(String patientId, String purpose, String diagnosis) {
        this.patientId = patientId;
        this.purpose = purpose;
        this.diagnosis = diagnosis;
    }

    static final ConsentExtractor<Visit> EXTRACTOR = new ConsentExtractor<>() {
        @Override
        public String principalId(Visit v) {
            return v.patientId;
        }

        @Override
        public String purposeId(Visit v) {
            return v.purpose;
        }
    };

    @Override
    public boolean equals(Object o) {
        return o instanceof Visit v && Objects.equals(patientId, v.patientId)
                && Objects.equals(purpose, v.purpose) && Objects.equals(diagnosis, v.diagnosis);
    }

    @Override
    public int hashCode() {
        return Objects.hash(patientId, purpose, diagnosis);
    }

    @Override
    public String toString() {
        return patientId + "/" + purpose + "/" + diagnosis;
    }
}
