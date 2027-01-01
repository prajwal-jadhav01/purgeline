package io.github.prajwaljadhav01.purgeline;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.stream.Collectors;

/** Creates purgeline's tables if they don't exist. Safe to run on every start. */
public final class Schema {

    private Schema() {}

    public static void install(ConnectionFactory db) {
        String sql;
        try (InputStream in = Schema.class.getResourceAsStream("/purgeline/schema.sql")) {
            if (in == null) {
                throw new PurgelineException("schema.sql missing from the classpath");
            }
            sql = new String(in.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new PurgelineException("could not read schema.sql", e);
        }
        String withoutComments = sql.lines()
                .filter(line -> !line.trim().startsWith("--"))
                .collect(Collectors.joining("\n"));
        try (Connection c = db.open(); Statement st = c.createStatement()) {
            for (String statement : withoutComments.split(";")) {
                if (!statement.isBlank()) {
                    st.execute(statement);
                }
            }
        } catch (SQLException e) {
            throw new PurgelineException("could not install schema", e);
        }
    }
}
