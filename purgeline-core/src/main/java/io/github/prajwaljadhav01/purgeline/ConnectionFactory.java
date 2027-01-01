package io.github.prajwaljadhav01.purgeline;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;

/** Opens a JDBC connection. A {@code DataSource::getConnection} method reference fits. */
@FunctionalInterface
public interface ConnectionFactory {

    Connection open() throws SQLException;

    static ConnectionFactory of(String url, String user, String password) {
        return () -> DriverManager.getConnection(url, user, password);
    }
}
