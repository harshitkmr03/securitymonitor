package com.harshit.securitymonitor.service;

import com.harshit.securitymonitor.entity.AccessLog;
import com.harshit.securitymonitor.entity.AccessStatus;
import com.harshit.securitymonitor.entity.User;
import com.harshit.securitymonitor.exception.ApiException;
import com.harshit.securitymonitor.repository.AccessLogRepository;
import com.harshit.securitymonitor.repository.UserRepository;
import jakarta.persistence.criteria.Predicate;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.http.HttpStatus;
import org.springframework.lang.NonNull;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Locale;

@Service
public class LogService {

    private final AccessLogRepository accessLogRepository;
    private final UserRepository userRepository;

    public LogService(AccessLogRepository accessLogRepository, UserRepository userRepository) {
        this.accessLogRepository = accessLogRepository;
        this.userRepository = userRepository;
    }

    public Page<AccessLog> getLogs(String status, String ip, Integer userId, LocalDateTime from,
                                   LocalDateTime to, @NonNull Pageable pageable) {
        return accessLogRepository.findAll(buildSpecification(userId, status, ip, from, to), pageable);
    }

    public Page<AccessLog> getUserLogs(String username, String status, String ip,
                                       LocalDateTime from, LocalDateTime to, @NonNull Pageable pageable) {
        User user = userRepository.findByUsername(username)
                .orElseThrow(() -> new ApiException(HttpStatus.NOT_FOUND, "Authenticated user no longer exists"));
        return accessLogRepository.findAll(
                buildSpecification(user.getId(), status, ip, from, to), pageable);
    }

    public String exportLogsCsv(String status, String ip, Integer userId, LocalDateTime from, LocalDateTime to) {
        List<AccessLog> logs = accessLogRepository.findAll(
                buildSpecification(userId, status, ip, from, to),
                Sort.by(Sort.Direction.DESC, "loginTime"));
        StringBuilder csv = new StringBuilder("id,user_id,login_time,ip_address,status\n");
        for (AccessLog entry : logs) {
            csv.append(entry.getId() != null ? entry.getId() : "")
                    .append(',')
                    .append(entry.getUserId() != null ? entry.getUserId() : "")
                    .append(',')
                    .append(escapeCsv(entry.getLoginTime() != null ? entry.getLoginTime().toString() : ""))
                    .append(',')
                    .append(escapeCsv(entry.getIpAddress()))
                    .append(',')
                    .append(escapeCsv(entry.getStatus() != null ? entry.getStatus().name() : ""))
                    .append('\n');
        }
        return csv.toString();
    }

    private static String escapeCsv(String value) {
        if (value == null) {
            return "";
        }
        String sanitized = value;
        if (!sanitized.isEmpty() && (sanitized.charAt(0) == '=' || sanitized.charAt(0) == '+'
                || sanitized.charAt(0) == '-' || sanitized.charAt(0) == '@')) {
            sanitized = "'" + sanitized;
        }
        if (sanitized.contains(",") || sanitized.contains("\"") || sanitized.contains("\n")) {
            return "\"" + sanitized.replace("\"", "\"\"") + "\"";
        }
        return sanitized;
    }

    private Specification<AccessLog> buildSpecification(Integer userId, String status, String ip,
                                                        LocalDateTime from, LocalDateTime to) {
        if (from != null && to != null && from.isAfter(to)) {
            throw new IllegalArgumentException("'from' must be earlier than or equal to 'to'");
        }
        AccessStatus requestedStatus = null;
        if (status != null && !status.isBlank()) {
            try {
                requestedStatus = AccessStatus.valueOf(status.trim().toUpperCase(Locale.ROOT));
            } catch (IllegalArgumentException ex) {
                throw new IllegalArgumentException("Unsupported access log status: " + status);
            }
        }
        AccessStatus statusFilter = requestedStatus;
        return (root, query, builder) -> {
            Predicate predicate = builder.conjunction();
            if (userId != null) {
                predicate = builder.and(predicate, builder.equal(root.get("userId"), userId));
            }
            if (statusFilter != null) {
                predicate = builder.and(predicate, builder.equal(root.get("status"), statusFilter));
            }
            if (ip != null && !ip.isBlank()) {
                predicate = builder.and(predicate, builder.equal(root.get("ipAddress"), ip.trim()));
            }
            if (from != null) {
                predicate = builder.and(predicate, builder.greaterThanOrEqualTo(root.get("loginTime"), from));
            }
            if (to != null) {
                predicate = builder.and(predicate, builder.lessThanOrEqualTo(root.get("loginTime"), to));
            }
            return predicate;
        };
    }
}
