package io.github.prajwaljadhav01.purgeline;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.Statement;
import java.time.Instant;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;

/**
 * The same lifecycle against a real PostgreSQL. Skipped unless PURGELINE_PG_URL is set, e.g.
 * <pre>
 * docker run -d --name pl-pg -e POSTGRES_PASSWORD=pl -p 5432:5432 postgres:17
 * PURGELINE_PG_URL=jdbc:postgresql://localhost:5432/postgres PURGELINE_PG_PASSWORD=pl mvn test
 * </pre>
 */
@EnabledIfEnvironmentVariable(named = "PURGELINE_PG_URL", matches = ".+")
class PostgresIT {

    @Test
    void fullLifecycleOnPostgres() throws Exception {
        ConnectionFactory db = ConnectionFactory.of(System.getenv("PURGELINE_PG_URL"),
                System.getenv().getOrDefault("PURGELINE_PG_USER", "postgres"),
                System.getenv().getOrDefault("PURGELINE_PG_PASSWORD", ""));
        try (Connection c = db.open(); Statement st = c.createStatement()) {
            st.execute("DROP TABLE IF EXISTS pl_keys, pl_legal_holds, pl_audit");
        }
        Purgeline pl = Purgeline.builder(db, MasterKey.generate(), CertificateSigner.generate()).build();

        pl.grant("patient-42", "care", Instant.parse("2030-01-01T00:00:00Z"));
        String stored = pl.cipher().encrypt("patient-42", "care", "diagnosis", "E11.9").orElseThrow();
        assertEquals(Optional.of("E11.9"), pl.cipher().decrypt("diagnosis", stored));

        ErasureCertificate cert = pl.withdraw("patient-42", null, "prg_pg", "erasure request");
        assertEquals(1, cert.keysShredded().size());
        assertEquals(Optional.empty(), pl.cipher().decrypt("diagnosis", stored));
        assertTrue(CertificateSigner.verify(cert, pl.signerPublicKey()));
        assertTrue(pl.audit().verify().intact(), "hashes must survive PostgreSQL's timestamp round trip");
    }
}
