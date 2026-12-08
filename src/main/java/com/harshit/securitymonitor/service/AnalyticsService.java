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
        LocalDateTime since = LocalDateTime.now().minusHours(24);
        Object[] rawCounts = accessLogRepository.countRecentLogins(since);
        Object[] counts = (rawCounts != null && rawCounts.length > 0 && rawCounts[0] instanceof Object[] nested)
                ? nested
                : rawCounts;
        long successes = counts != null && counts.length > 0 && counts[0] != null ? ((Number) counts[0]).longValue() : 0L;
        long failures = counts != null && counts.length > 1 && counts[1] != null ? ((Number) counts[1]).longValue() : 0L;
        long blocked = counts != null && counts.length > 2 && counts[2] != null ? ((Number) counts[2]).longValue() : 0L;

        List<Map<String, Object>> timeline = accessLogRepository.findHourlyLoginCounts(since).stream()
                .map(row -> Map.<String, Object>of(
                        "bucket", toLocalDateTime(row[0]),
                        "successCount", ((Number) row[1]).longValue(),
                        "failedCount", ((Number) row[2]).longValue(),
                        "blockedCount", ((Number) row[3]).longValue()))
                .toList();
        List<Map<String, Object>> topOffendingIps = accessLogRepository.findTopOffendingIps(since).stream()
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
