package com.harshit.securitymonitor.config;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

class DatabaseUrlTests {

    @Test
    void convertsRenderUriWithoutEmbeddingCredentialsInJdbcUrl() {
        String jdbcUrl = DatabaseUrl.toJdbcUrl(
                "postgresql://demo:secret@db.example.com:5432/security_monitoring_db?sslmode=require");

        assertEquals("jdbc:postgresql://db.example.com:5432/security_monitoring_db?sslmode=require", jdbcUrl);
        assertFalse(jdbcUrl.contains("demo"));
        assertFalse(jdbcUrl.contains("secret"));
    }

    @Test
    void rejectsMalformedDatabaseUriWithoutEchoingItsValue() {
        IllegalArgumentException exception = assertThrows(
                IllegalArgumentException.class,
                () -> DatabaseUrl.toJdbcUrl("not-a-uri-with-a-secret"));

        assertFalse(exception.getMessage().contains("secret"));
    }
}
