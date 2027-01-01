package io.github.prajwaljadhav01.purgeline.flink;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.prajwaljadhav01.purgeline.CertificateSigner;
import io.github.prajwaljadhav01.purgeline.ConnectionFactory;
import io.github.prajwaljadhav01.purgeline.MasterKey;
import io.github.prajwaljadhav01.purgeline.Purgeline;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.apache.flink.configuration.PipelineOptions;
import org.apache.flink.table.api.EnvironmentSettings;
import org.apache.flink.table.api.TableEnvironment;
import org.apache.flink.types.Row;
import org.apache.flink.util.CloseableIterator;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/** Runs the SQL functions in a real (local) Flink job. */
class PurgelineSqlFunctionsTest {

    private String url;
    private MasterKey master;
    private Purgeline pl;

    @BeforeEach
    void setUp() {
        url = "jdbc:h2:mem:" + UUID.randomUUID() + ";DB_CLOSE_DELAY=-1";
        master = MasterKey.generate();
        pl = Purgeline.builder(ConnectionFactory.of(url, "sa", ""), master, CertificateSigner.generate()).build();
    }

    private TableEnvironment tableEnv() {
        TableEnvironment t = TableEnvironment.create(EnvironmentSettings.inBatchMode());
        t.getConfig().set(PipelineOptions.GLOBAL_JOB_PARAMETERS, Map.of(
                "purgeline.jdbc.url", url,
                "purgeline.jdbc.user", "sa",
                "purgeline.master-key", master.toBase64(),
                "purgeline.cache-ttl-seconds", "0"));
        t.executeSql("CREATE TEMPORARY FUNCTION PL_ENCRYPT AS 'io.github.prajwaljadhav01.purgeline.flink.PlEncrypt'");
        t.executeSql("CREATE TEMPORARY FUNCTION PL_DECRYPT AS 'io.github.prajwaljadhav01.purgeline.flink.PlDecrypt'");
        t.executeSql("CREATE TEMPORARY FUNCTION PL_TOKEN AS 'io.github.prajwaljadhav01.purgeline.flink.PlToken'");
        return t;
    }

    private List<Row> run(TableEnvironment t, String sql) throws Exception {
        List<Row> rows = new ArrayList<>();
        try (CloseableIterator<Row> it = t.executeSql(sql).collect()) {
            it.forEachRemaining(rows::add);
        }
        return rows;
    }

    @Test
    void encryptsOnlyForConsentedPeopleAndErasesOnWithdrawal() throws Exception {
        pl.grant("p1", "care", null);
        pl.grant("p2", "care", null);
        TableEnvironment t = tableEnv();

        List<Row> rows = run(t,
                "SELECT patient_id, PL_ENCRYPT(diagnosis, patient_id, 'care', 'diagnosis') AS dx, "
                        + "PL_TOKEN(patient_id, patient_id, 'care', 'patient_id') AS tok "
                        + "FROM (VALUES ('p1', 'E11.9'), ('p2', 'I10'), ('p3', 'J45')) AS v(patient_id, diagnosis) "
                        + "ORDER BY patient_id");

        String p1dx = (String) rows.get(0).getField("dx");
        String p2dx = (String) rows.get(1).getField("dx");
        assertTrue(p1dx.startsWith("pl1:"));
        assertTrue(((String) rows.get(0).getField("tok")).startsWith("plt1:"));
        assertNotEquals(rows.get(0).getField("tok"), rows.get(1).getField("tok"));
        assertNull(rows.get(2).getField("dx"), "p3 never consented: nothing written, not even plaintext");

        pl.withdraw("p1", "care", "prg_test", "consent withdrawn");

        List<Row> decrypted = run(t,
                "SELECT PL_DECRYPT(dx, 'diagnosis') AS dx FROM (VALUES ('" + p1dx + "', 1), ('" + p2dx + "', 2)) AS v(dx, n) ORDER BY n");
        assertNull(decrypted.get(0).getField("dx"), "p1 withdrew: their stored diagnosis is gone");
        assertEquals("I10", decrypted.get(1).getField("dx"));
    }
}
