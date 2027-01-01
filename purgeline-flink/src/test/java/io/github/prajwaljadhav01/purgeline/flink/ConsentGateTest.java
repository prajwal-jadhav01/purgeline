package io.github.prajwaljadhav01.purgeline.flink;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.List;
import java.util.stream.Collectors;
import org.apache.flink.api.common.typeinfo.TypeInformation;
import org.apache.flink.api.common.typeinfo.Types;
import org.apache.flink.streaming.api.operators.co.KeyedCoProcessOperator;
import org.apache.flink.streaming.runtime.streamrecord.StreamRecord;
import org.apache.flink.streaming.util.KeyedTwoInputStreamOperatorTestHarness;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class ConsentGateTest {

    private ConsentGate<Visit> gate;
    private KeyedTwoInputStreamOperatorTestHarness<String, Visit, ConsentEvent, Visit> harness;

    @BeforeEach
    void setUp() throws Exception {
        gate = new ConsentGate<>(Visit.EXTRACTOR, TypeInformation.of(Visit.class));
        harness = new KeyedTwoInputStreamOperatorTestHarness<>(
                new KeyedCoProcessOperator<>(gate),
                v -> v.patientId,
                e -> e.principalId,
                Types.STRING);
        harness.setProcessingTime(1_000);
        harness.open();
    }

    @AfterEach
    void tearDown() throws Exception {
        harness.close();
    }

    @Test
    void blocksRecordsUntilConsentIsGranted() throws Exception {
        harness.processElement1(new StreamRecord<>(new Visit("p1", "care", "early")));
        harness.processElement2(new StreamRecord<>(ConsentEvent.granted("p1", "care")));
        harness.processElement1(new StreamRecord<>(new Visit("p1", "care", "after-grant")));

        assertEquals(List.of("after-grant"), passed());
        assertEquals(List.of("early"), blocked());
    }

    @Test
    void withdrawalStopsTheVeryNextRecord() throws Exception {
        harness.processElement2(new StreamRecord<>(ConsentEvent.granted("p1", "care")));
        harness.processElement1(new StreamRecord<>(new Visit("p1", "care", "v1")));
        harness.processElement2(new StreamRecord<>(ConsentEvent.withdrawn("p1", "care")));
        harness.processElement1(new StreamRecord<>(new Visit("p1", "care", "v2")));

        assertEquals(List.of("v1"), passed());
        assertEquals(List.of("v2"), blocked());
    }

    @Test
    void consentIsPerPurposeAndPerPerson() throws Exception {
        harness.processElement2(new StreamRecord<>(ConsentEvent.granted("p1", "care")));
        harness.processElement1(new StreamRecord<>(new Visit("p1", "research", "wrong-purpose")));
        harness.processElement1(new StreamRecord<>(new Visit("p2", "care", "other-person")));
        harness.processElement1(new StreamRecord<>(new Visit("p1", "care", "ok")));

        assertEquals(List.of("ok"), passed());
        assertEquals(List.of("wrong-purpose", "other-person"), blocked());
    }

    @Test
    void eraseTimeEndsConsentAndCleansState() throws Exception {
        harness.processElement2(new StreamRecord<>(ConsentEvent.grantedUntil("p1", "abdm-consent-7f3e", 5_000)));
        harness.processElement1(new StreamRecord<>(new Visit("p1", "abdm-consent-7f3e", "before")));

        harness.setProcessingTime(5_000);
        harness.processElement1(new StreamRecord<>(new Visit("p1", "abdm-consent-7f3e", "after")));

        assertEquals(List.of("before"), passed());
        assertEquals(List.of("after"), blocked());
        assertEquals(0, harness.numKeyedStateEntries(), "expired purpose removed from state");
    }

    @Test
    void consentStateSurvivesACheckpointRestore() throws Exception {
        harness.processElement2(new StreamRecord<>(ConsentEvent.granted("p1", "care")));
        var snapshot = harness.snapshot(1L, 1L);
        harness.close();

        harness = new KeyedTwoInputStreamOperatorTestHarness<>(
                new KeyedCoProcessOperator<>(new ConsentGate<>(Visit.EXTRACTOR, TypeInformation.of(Visit.class))),
                v -> v.patientId, e -> e.principalId, Types.STRING);
        harness.initializeState(snapshot);
        harness.open();
        harness.processElement1(new StreamRecord<>(new Visit("p1", "care", "after-restore")));

        assertEquals(List.of("after-restore"), passed());
    }

    private List<String> passed() {
        return harness.extractOutputValues().stream().map(v -> v.diagnosis).collect(Collectors.toList());
    }

    private List<String> blocked() {
        var out = harness.getSideOutput(gate.blocked());
        return out == null ? List.of() : out.stream().map(r -> r.getValue().diagnosis).collect(Collectors.toList());
    }
}
