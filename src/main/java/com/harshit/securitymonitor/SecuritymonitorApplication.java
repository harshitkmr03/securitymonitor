package com.harshit.securitymonitor;

import com.harshit.securitymonitor.config.DatabaseUrl;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.ComponentScan;
import org.springframework.scheduling.annotation.EnableAsync;

@SpringBootApplication
@EnableAsync
@ComponentScan("com.harshit.securitymonitor")
public class SecuritymonitorApplication {

    public static void main(String[] args) {
        String explicitJdbcUrl = System.getenv("DB_URL");
        String databaseUrl = System.getenv("DATABASE_URL");
        if ((explicitJdbcUrl == null || explicitJdbcUrl.isBlank())
                && databaseUrl != null && !databaseUrl.isBlank()) {
            System.setProperty("spring.datasource.url", DatabaseUrl.toJdbcUrl(databaseUrl));
        }
        SpringApplication.run(SecuritymonitorApplication.class, args);
    }
}
