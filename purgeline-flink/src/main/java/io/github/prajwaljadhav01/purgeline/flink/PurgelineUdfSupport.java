package io.github.prajwaljadhav01.purgeline.flink;

import io.github.prajwaljadhav01.purgeline.ConnectionFactory;
import io.github.prajwaljadhav01.purgeline.FieldCipher;
import io.github.prajwaljadhav01.purgeline.KeyStore;
import io.github.prajwaljadhav01.purgeline.MasterKey;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.apache.flink.table.functions.FunctionContext;

/**
 * Builds one {@link FieldCipher} per task manager JVM from job parameters, shared by every
 * purgeline SQL function so they share one key cache.
 *
 * <p>Job parameters ({@code pipeline.global-job-parameters}):
 * <ul>
 *   <li>{@code purgeline.jdbc.url}, {@code purgeline.jdbc.user}, {@code purgeline.jdbc.password}</li>
 *   <li>{@code purgeline.master-key}: base64url AES-256 key (from {@code MasterKey.toBase64()}).
 *       Prefer injecting it from a secret, not writing it in SQL files.</li>
 *   <li>{@code purgeline.cache-ttl-seconds}: optional, default 30. Upper bound on how long a
 *       shredded key can still be used by a running job.</li>
 * </ul>
 */
final class PurgelineUdfSupport {

    private static final Map<String, FieldCipher> CIPHERS = new ConcurrentHashMap<>();

    private PurgelineUdfSupport() {}

    static FieldCipher cipher(FunctionContext ctx) {
        String url = required(ctx, "purgeline.jdbc.url");
        String user = ctx.getJobParameter("purgeline.jdbc.user", "");
        String password = ctx.getJobParameter("purgeline.jdbc.password", "");
        String master = required(ctx, "purgeline.master-key");
        long ttl = Long.parseLong(ctx.getJobParameter("purgeline.cache-ttl-seconds", "30"));
        String cacheKey = url + "|" + user + "|" + Integer.toHexString(master.hashCode()) + "|" + ttl;
        return CIPHERS.computeIfAbsent(cacheKey, k -> {
            KeyStore keys = new KeyStore(ConnectionFactory.of(url, user, password), MasterKey.fromBase64(master));
            return new FieldCipher(keys, Duration.ofSeconds(ttl), java.time.Clock.systemUTC());
        });
    }

    private static String required(FunctionContext ctx, String key) {
        String v = ctx.getJobParameter(key, null);
        if (v == null || v.isBlank()) {
            throw new IllegalStateException("missing job parameter " + key);
        }
        return v;
    }
}
