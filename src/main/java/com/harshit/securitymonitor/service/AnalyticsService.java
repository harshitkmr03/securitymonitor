package com.harshit.securitymonitor.service;

import com.harshit.securitymonitor.repository.AccessLogRepository;
import com.harshit.securitymonitor.repository.UserRepository;
import org.springframework.stereotype.Service;

import java.sql.Timestamp;
import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;

@Service
public class AnalyticsService {

    private final AccessLogRepository accessLogRepository;
    private final UserRepository userRepository;
    private final com.harshit.securitymonitor.repository.ThreatAlertRepository threatAlertRepository;

    public AnalyticsService(AccessLogRepository accessLogRepository, UserRepository userRepository,
                            com.harshit.securitymonitor.repository.ThreatAlertRepository threatAlertRepository) {
        this.accessLogRepository = accessLogRepository;
        this.userRepository = userRepository;
        this.threatAlertRepository = threatAlertRepository;
    }

    public Map<String, Object> getSummary() {
        Object[] counts = accessLogRepository.countRecentLogins();
        long successes = ((Number) counts[0]).longValue();
        long failures = ((Number) counts[1]).longValue();
        long blocked = ((Number) counts[2]).longValue();

        List<Map<String, Object>> timeline = accessLogRepository.findHourlyLoginCounts().stream()
                .map(row -> Map.<String, Object>of(
                        "bucket", toLocalDateTime(row[0]),
                        "successCount", ((Number) row[1]).longValue(),
                        "failedCount", ((Number) row[2]).longValue(),
                        "blockedCount", ((Number) row[3]).longValue()))
                .toList();
        List<Map<String, Object>> topOffendingIps = accessLogRepository.findTopOffendingIps().stream()
                .map(row -> Map.<String, Object>of(
                        "ipAddress", row[0],
                        "attempts", ((Number) row[1]).longValue()))
                .toList();

        return Map.of(
                "totalLogins", successes + failures + blocked,
                "successfulLogins", successes,
                "failedLogins", failures,
                "blockedLogins", blocked,
                "openThreats", threatAlertRepository.countByStatus("OPEN"),
                "currentlyLockedAccounts", userRepository.countByIsLockedTrue(),
                "timeline", timeline,
                "topOffendingIps", topOffendingIps);
    }

    private LocalDateTime toLocalDateTime(Object value) {
        if (value instanceof Timestamp timestamp) {
            return timestamp.toLocalDateTime();
        }
        if (value instanceof LocalDateTime dateTime) {
            return dateTime;
        }
        throw new IllegalStateException("Unsupported timestamp value returned by analytics query");
    }
}
