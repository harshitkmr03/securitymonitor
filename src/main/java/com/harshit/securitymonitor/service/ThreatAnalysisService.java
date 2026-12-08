package com.harshit.securitymonitor.service;

import com.harshit.securitymonitor.dto.AuthDtos.ThreatSummaryResponse;
import com.harshit.securitymonitor.entity.AccessLog;
import com.harshit.securitymonitor.entity.AccessStatus;
import com.harshit.securitymonitor.entity.ThreatAlert;
import com.harshit.securitymonitor.entity.User;
import com.harshit.securitymonitor.repository.AccessLogRepository;
import com.harshit.securitymonitor.repository.ThreatAlertRepository;
import com.harshit.securitymonitor.repository.UserRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestClient;
import org.springframework.web.server.ResponseStatusException;

import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.stream.Collectors;

@Service
public class ThreatAnalysisService {

    private static final Logger log = LoggerFactory.getLogger(ThreatAnalysisService.class);

    private final ThreatAlertRepository threatAlertRepository;
    private final AccessLogRepository accessLogRepository;
    private final UserRepository userRepository;
    private final RestClient restClient;

    @Value("${security.ai.api-key:}")
    private String aiApiKey;

    @Value("${security.ai.base-url:https://api.openai.com/v1}")
    private String aiBaseUrl;

    @Value("${security.ai.model:gpt-4o-mini}")
    private String aiModel;

    public ThreatAnalysisService(ThreatAlertRepository threatAlertRepository,
                                 AccessLogRepository accessLogRepository,
                                 UserRepository userRepository,
                                 RestClient.Builder restClientBuilder) {
        this.threatAlertRepository = threatAlertRepository;
        this.accessLogRepository = accessLogRepository;
        this.userRepository = userRepository;
        SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
        factory.setConnectTimeout((int) Duration.ofSeconds(4).toMillis());
        factory.setReadTimeout((int) Duration.ofSeconds(8).toMillis());
        this.restClient = restClientBuilder.requestFactory(factory).build();
    }

    public ThreatSummaryResponse analyzeThreat(Integer threatId) {
        ThreatAlert alert = threatAlertRepository.findById(threatId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Threat alert not found"));

        User user = alert.getUserId() != null
                ? userRepository.findById(alert.getUserId()).orElse(null)
                : null;

        List<AccessLog> recentLogs = alert.getUserId() != null
                ? accessLogRepository.findAll(
                        (root, query, cb) -> cb.equal(root.get("userId"), alert.getUserId()),
                        PageRequest.of(0, 20, Sort.by(Sort.Direction.DESC, "loginTime")))
                .getContent()
                : List.of();

        int recentFailures = (int) recentLogs.stream()
                .filter(entry -> entry.getStatus() == AccessStatus.FAILED
                        || entry.getStatus() == AccessStatus.BLOCKED_ATTEMPT
                        || entry.getStatus() == AccessStatus.ACCOUNT_LOCKED_BY_SYSTEM)
                .count();

        List<String> distinctIpList = recentLogs.stream()
                .map(AccessLog::getIpAddress)
                .filter(ip -> ip != null && !ip.isBlank())
                .distinct()
                .toList();

        boolean accountLocked = user != null && Boolean.TRUE.equals(user.getIsLocked());
        String riskLevel = computeRiskLevel(alert, recentFailures, distinctIpList.size());

        String heuristicSummary = buildHeuristicSummary(alert, user, recentFailures, distinctIpList, accountLocked);
        String recommendations = buildRecommendations(accountLocked, distinctIpList.size(), alert);

        if (aiApiKey != null && !aiApiKey.isBlank()) {
            String llmSummary = tryLlmSummary(alert, heuristicSummary, recentLogs);
            if (llmSummary != null) {
                return new ThreatSummaryResponse(
                        alert.getId(),
                        riskLevel,
                        recentFailures,
                        distinctIpList.size(),
                        accountLocked,
                        llmSummary,
                        recommendations,
                        "llm"
                );
            }
        }

        return new ThreatSummaryResponse(
                alert.getId(),
                riskLevel,
                recentFailures,
                distinctIpList.size(),
                accountLocked,
                heuristicSummary,
                recommendations,
                "heuristic"
        );
    }

    private String computeRiskLevel(ThreatAlert alert, int recentFailures, int distinctIps) {
        if (ThreatAlert.SEVERITY_CRITICAL.equals(alert.getSeverity()) || distinctIps >= 3 || recentFailures >= 6) {
            return ThreatAlert.SEVERITY_CRITICAL;
        }
        if (ThreatAlert.SEVERITY_HIGH.equals(alert.getSeverity()) || recentFailures >= 3) {
            return ThreatAlert.SEVERITY_HIGH;
        }
        return alert.getSeverity() != null ? alert.getSeverity() : ThreatAlert.SEVERITY_MEDIUM;
    }

    private String buildHeuristicSummary(ThreatAlert alert, User user, int recentFailures,
                                         List<String> distinctIps, boolean accountLocked) {
        String subject = user != null ? "user '" + user.getUsername() + "'" : "userId " + alert.getUserId();
        String ipSummary = distinctIps.isEmpty()
                ? (alert.getIpAddress() != null ? alert.getIpAddress() : "unknown IP")
                : String.join(", ", distinctIps);
        return String.format(
                "Threat #%d (%s) triggered for %s: %s. Observed %d failed/blocked events across %d IP(s) [%s]. Account lock state: %s.",
                alert.getId(),
                alert.getStatus(),
                subject,
                Objects.toString(alert.getReason(), "Suspicious authentication pattern"),
                recentFailures,
                distinctIps.size(),
                ipSummary,
                accountLocked ? "LOCKED" : "ACTIVE"
        );
    }

    private String buildRecommendations(boolean accountLocked, int distinctIps, ThreatAlert alert) {
        StringBuilder sb = new StringBuilder();
        if (distinctIps > 1) {
            sb.append("1. Potential distributed credential stuffing detected across multiple IPs; verify origin ASN/VPN usage. ");
        } else {
            sb.append("1. Verify whether IP ").append(Objects.toString(alert.getIpAddress(), "on record"))
                    .append(" belongs to the legitimate account owner. ");
        }
        if (accountLocked) {
            sb.append("2. Keep account locked until out-of-band identity verification and password rotation are completed. ");
        } else {
            sb.append("2. Consider rotating active sessions and enforcing password reset if unauthorized access is suspected. ");
        }
        sb.append("3. Mark alert INVESTIGATING while reviewing logs, then RESOLVED or FALSE_POSITIVE with audit notes.");
        return sb.toString();
    }

    @SuppressWarnings("unchecked")
    private String tryLlmSummary(ThreatAlert alert, String fallbackContext, List<AccessLog> recentLogs) {
        try {
            String timeline = recentLogs.stream()
                    .limit(10)
                    .map(l -> l.getLoginTime() + " | " + l.getIpAddress() + " | " + l.getStatus())
                    .collect(Collectors.joining("\n"));

            Map<String, Object> payload = Map.of(
                    "model", aiModel,
                    "temperature", 0.2,
                    "max_tokens", 180,
                    "messages", List.of(
                            Map.of("role", "system", "content",
                                    "You are a concise SOC analyst. Summarize the authentication threat in 2-3 factual sentences."),
                            Map.of("role", "user", "content",
                                    "Context: " + fallbackContext + "\nRecent logs:\n" + timeline)
                    )
            );

            Map<String, Object> response = restClient.post()
                    .uri(aiBaseUrl + "/chat/completions")
                    .header("Authorization", "Bearer " + aiApiKey.trim())
                    .contentType(MediaType.APPLICATION_JSON)
                    .body(payload)
                    .retrieve()
                    .body(Map.class);

            if (response != null && response.get("choices") instanceof List<?> choices && !choices.isEmpty()) {
                Object first = choices.get(0);
                if (first instanceof Map<?, ?> choiceMap
                        && choiceMap.get("message") instanceof Map<?, ?> msgMap
                        && msgMap.get("content") instanceof String content
                        && !content.isBlank()) {
                    return content.trim();
                }
            }
        } catch (Exception ex) {
            log.warn("AI summary fallback triggered for threatId={}: {}", alert.getId(), ex.getMessage());
        }
        return null;
    }
}
