package com.harshit.securitymonitor.config;

import java.net.URI;

public final class DatabaseUrl {

    private DatabaseUrl() {
    }

    public static String toJdbcUrl(String databaseUrl) {
        final URI uri;
        try {
            uri = URI.create(databaseUrl);
        } catch (IllegalArgumentException exception) {
            throw new IllegalArgumentException("DATABASE_URL must be a valid PostgreSQL connection URI");
        }

        String scheme = uri.getScheme();
        if (!"postgres".equalsIgnoreCase(scheme) && !"postgresql".equalsIgnoreCase(scheme)) {
            throw new IllegalArgumentException("DATABASE_URL must use the PostgreSQL URI scheme");
        }
        if (uri.getHost() == null || uri.getRawPath() == null || uri.getRawPath().length() < 2) {
            throw new IllegalArgumentException("DATABASE_URL must include a host and database name");
        }
        if (uri.getRawFragment() != null) {
            throw new IllegalArgumentException("DATABASE_URL must not include a fragment");
        }

        StringBuilder jdbcUrl = new StringBuilder("jdbc:postgresql://").append(uri.getHost());
        if (uri.getPort() >= 0) {
            jdbcUrl.append(':').append(uri.getPort());
        }
        jdbcUrl.append(uri.getRawPath());
        if (uri.getRawQuery() != null) {
            jdbcUrl.append('?').append(uri.getRawQuery());
        }
        return jdbcUrl.toString();
    }
}
