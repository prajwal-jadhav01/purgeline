package io.github.prajwaljadhav01.purgeline.flink;

import org.apache.flink.api.common.state.MapState;
import org.apache.flink.api.common.state.MapStateDescriptor;
import org.apache.flink.api.common.typeinfo.TypeInformation;
import org.apache.flink.api.common.typeinfo.Types;
import org.apache.flink.api.java.functions.KeySelector;
import org.apache.flink.streaming.api.datastream.DataStream;
import org.apache.flink.streaming.api.datastream.SingleOutputStreamOperator;
import org.apache.flink.streaming.api.functions.co.KeyedCoProcessFunction;
import org.apache.flink.util.Collector;
import org.apache.flink.util.OutputTag;

/**
 * Lets a record through only while its person has active consent for its purpose.
 *
 * <p>Both streams are keyed by principal id, so consent state is sharded across the job the same
 * way as the data (it scales to millions of people, unlike broadcast state). For each person the
 * gate keeps the purposes they currently consent to, and when each one ends. A withdrawal takes
 * effect for the very next record. An erase time ({@code eraseAtMillis}) is enforced with a
 * processing-time timer.
 *
 * <p>Records that are stopped go to the {@link #blocked()} side output, so you can count them,
 * audit them, or hold them for replay if a grant event was simply late.
 *
 * <p>Default is deny: a record for someone the gate has never seen a grant for is blocked. Make
 * sure the consent stream starts from the beginning (for example a compacted Kafka topic), so
 * the gate knows every existing grant.
 */
public class ConsentGate<T> extends KeyedCoProcessFunction<String, T, ConsentEvent, T> {

    private static final long UNTIL_WITHDRAWN = Long.MAX_VALUE;

    private final ConsentExtractor<T> extractor;
    private final OutputTag<T> blockedTag;

    /** purpose id -> erase time in epoch millis ({@link #UNTIL_WITHDRAWN} if none). */
    private transient MapState<String, Long> activePurposes;

    public ConsentGate(ConsentExtractor<T> extractor, TypeInformation<T> type) {
        this.extractor = extractor;
        this.blockedTag = new OutputTag<>("purgeline-blocked", type);
    }

    /**
     * Wires the gate between a data stream and a consent stream.
     *
     * <pre>{@code
     * ConsentGate<Visit> gate = new ConsentGate<>(extractor, visits.getType());
     * SingleOutputStreamOperator<Visit> allowed = ConsentGate.apply(visits, consents, gate);
     * DataStream<Visit> blocked = allowed.getSideOutput(gate.blocked());
     * }</pre>
     */
    public static <T> SingleOutputStreamOperator<T> apply(
            DataStream<T> data, DataStream<ConsentEvent> consents, ConsentExtractor<T> extractor) {
        return apply(data, consents, new ConsentGate<>(extractor, data.getType()));
    }

    public static <T> SingleOutputStreamOperator<T> apply(
            DataStream<T> data, DataStream<ConsentEvent> consents, ConsentGate<T> gate) {
        return data.keyBy(new PrincipalOf<>(gate.extractor), Types.STRING)
                .connect(consents.keyBy(new ConsentPrincipal(), Types.STRING))
                .process(gate, data.getType())
                .name("purgeline-consent-gate")
                .uid("purgeline-consent-gate");
    }

    /** Side output with the records the gate stopped. */
    public OutputTag<T> blocked() {
        return blockedTag;
    }

    @Override
    public void open(org.apache.flink.api.common.functions.OpenContext ctx) throws Exception {
        activePurposes = getRuntimeContext().getMapState(
                new MapStateDescriptor<>("purgeline-active-purposes", Types.STRING, Types.LONG));
    }

    @Override
    public void processElement1(T record, Context ctx, Collector<T> out) throws Exception {
        String purpose = extractor.purposeId(record);
        Long eraseAt = purpose == null ? null : activePurposes.get(purpose);
        long now = ctx.timerService().currentProcessingTime();
        if (eraseAt != null && eraseAt > now) {
            out.collect(record);
        } else {
            ctx.output(blockedTag, record);
        }
    }

    @Override
    public void processElement2(ConsentEvent event, Context ctx, Collector<T> out) throws Exception {
        if (event.purposeId == null || event.type == null) {
            return;
        }
        switch (event.type) {
            case GRANTED -> {
                long eraseAt = event.eraseAtMillis == null ? UNTIL_WITHDRAWN : event.eraseAtMillis;
                activePurposes.put(event.purposeId, eraseAt);
                if (eraseAt != UNTIL_WITHDRAWN) {
                    ctx.timerService().registerProcessingTimeTimer(eraseAt);
                }
            }
            case WITHDRAWN, EXPIRED -> activePurposes.remove(event.purposeId);
            default -> throw new IllegalStateException("unknown consent event type " + event.type);
        }
    }

    @Override
    public void onTimer(long timestamp, OnTimerContext ctx, Collector<T> out) throws Exception {
        // Clean up purposes whose erase time has passed, so state doesn't grow forever.
        java.util.List<String> expired = new java.util.ArrayList<>();
        for (java.util.Map.Entry<String, Long> e : activePurposes.entries()) {
            if (e.getValue() <= timestamp) {
                expired.add(e.getKey());
            }
        }
        for (String purpose : expired) {
            activePurposes.remove(purpose);
        }
    }

    private static final class PrincipalOf<T> implements KeySelector<T, String> {
        private final ConsentExtractor<T> extractor;

        PrincipalOf(ConsentExtractor<T> extractor) {
            this.extractor = extractor;
        }

        @Override
        public String getKey(T value) {
            return extractor.principalId(value);
        }
    }

    private static final class ConsentPrincipal implements KeySelector<ConsentEvent, String> {
        @Override
        public String getKey(ConsentEvent value) {
            return value.principalId;
        }
    }
}
