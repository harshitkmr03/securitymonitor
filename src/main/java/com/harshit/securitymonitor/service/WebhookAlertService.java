package com.harshit.securitymonitor.service;

import com.harshit.securitymonitor.entity.ThreatAlert;
import com.harshit.securitymonitor.event.SecurityEvents.ThreatAlertCreatedEvent;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.MediaType;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Service;
import org.springframework.transaction.event.TransactionPhase;
import org.springframework.transaction.event.TransactionalEventListener;
import org.springframework.web.client.RestClient;

import java.time.Duration;
import java.util.Map;

@Service
public class WebhookAlertService {

    private static final Logger log = LoggerFactory.getLogger(WebhookAlertService.class);

    private final RestClient restClient;

    @Value("${security.webhook.url:}")
    private String webhookUrl;

    public WebhookAlertService(RestClient.Builder restClientBuilder) {
        SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
        factory.setConnectTimeout((int) Duration.ofSeconds(3).toMillis());
        factory.setReadTimeout((int) Duration.ofSeconds(5).toMillis());
        this.restClient = restClientBuilder.requestFactory(factory).build();
    }

    @Async
    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT, fallbackExecution = true)
    public void onThreatCreated(ThreatAlertCreatedEvent event) {
        if (webhookUrl == null || webhookUrl.isBlank()) {
            return;
        }
        ThreatAlert alert = event.threatAlert();
        if (!ThreatAlert.SEVERITY_HIGH.equals(alert.getSeverity())
                && !ThreatAlert.SEVERITY_CRITICAL.equals(alert.getSeverity())) {
            return;
        }

        String text = String.format("[SecurityMonitor][%s] Threat #%d (userId=%s, ip=%s): %s",
                alert.getSeverity(),
                alert.getId(),
                alert.getUserId(),
                alert.getIpAddress(),
                alert.getReason());

        try {
            restClient.post()
                    .uri(webhookUrl.trim())
                    .contentType(MediaType.APPLICATION_JSON)
                    .body(Map.of(
                            "text", text,
                            "threatId", alert.getId(),
                            "severity", alert.getSeverity(),
                            "status", alert.getStatus(),
                            "ipAddress", alert.getIpAddress() != null ? alert.getIpAddress() : "unknown"
                    ))
                    .retrieve()
                    .toBodilessEntity();
            log.info("Dispatched webhook alert for threatId={}", alert.getId());
        } catch (Exception ex) {
            log.warn("Failed to deliver webhook alert for threatId={}: {}", alert.getId(), ex.getMessage());
        }
    }
}
