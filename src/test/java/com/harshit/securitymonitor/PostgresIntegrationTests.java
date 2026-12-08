package com.harshit.securitymonitor;

import com.harshit.securitymonitor.service.AnalyticsService;
import com.harshit.securitymonitor.service.UserService;
import com.harshit.securitymonitor.entity.User;
import com.harshit.securitymonitor.exception.ApiException;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.test.context.ActiveProfiles;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@SpringBootTest(properties = {
        "spring.flyway.enabled=true",
        "spring.jpa.hibernate.ddl-auto=validate",
        "security.demo.enabled=true"
})
@Testcontainers(disabledWithoutDocker = true)
class PostgresIntegrationTests {

    @Container
    @ServiceConnection
    static PostgreSQLContainer<?> postgres = new PostgreSQLContainer<>("postgres:16-alpine");

    @Autowired private AnalyticsService analyticsService;
    @Autowired private UserService userService;

    @Test
    void flywaySchemaAndNativePostgresAnalyticsWorkEndToEnd() {
        Map<String, Object> summary = analyticsService.getSummary();
        assertThat((Long) summary.get("totalLogins")).isGreaterThan(0L);
        assertThat(summary.get("timeline")).isNotNull();
        assertThat(summary.get("topOffendingIps")).isNotNull();

        User u = new User();
        u.setUsername("pg-test-user");
        u.setPassword("secret123");
        userService.register(u);

        for (int i = 0; i < 3; i++) {
            assertThatThrownBy(() -> userService.login("pg-test-user", "wrong", "198.51.100.10"))
                    .isInstanceOf(ApiException.class);
        }
    }
}
