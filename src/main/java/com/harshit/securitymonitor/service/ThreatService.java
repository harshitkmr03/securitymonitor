package com.harshit.securitymonitor.service;

import com.harshit.securitymonitor.controller.ThreatController.ThreatUpdateRequest;
import com.harshit.securitymonitor.entity.ThreatAlert;
import com.harshit.securitymonitor.event.SecurityEvents.ThreatAlertUpdatedEvent;
import com.harshit.securitymonitor.repository.ThreatAlertRepository;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.http.HttpStatus;
import org.springframework.lang.NonNull;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.time.LocalDateTime;

@Service
public class ThreatService {

    private final ThreatAlertRepository threatAlertRepository;
    private final ApplicationEventPublisher eventPublisher;

    public ThreatService(ThreatAlertRepository threatAlertRepository,
                         ApplicationEventPublisher eventPublisher) {
        this.threatAlertRepository = threatAlertRepository;
        this.eventPublisher = eventPublisher;
    }

    public Page<ThreatAlert> getThreats(@NonNull Pageable pageable) {
        return threatAlertRepository.findAllByOrderByCreatedAtDesc(pageable);
    }

    @Transactional
    public ThreatAlert updateThreat(@NonNull Integer id, ThreatUpdateRequest request, String resolvedBy) {
        if (request.status() == null && request.severity() == null && request.resolutionNotes() == null) {
            throw new IllegalArgumentException("At least one of status, severity, or resolutionNotes is required");
        }
        ThreatAlert alert = threatAlertRepository.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Threat alert not found"));
        if (request.status() != null) {
            alert.setStatus(request.status());
        }
        if (request.severity() != null) {
            alert.setSeverity(request.severity());
        }
        if (ThreatAlert.STATUS_RESOLVED.equals(request.status())
                || ThreatAlert.STATUS_FALSE_POSITIVE.equals(request.status())) {
            alert.setResolvedBy(resolvedBy);
            alert.setResolvedAt(LocalDateTime.now());
        } else if (request.status() != null) {
            alert.setResolvedBy(null);
            alert.setResolvedAt(null);
        }
        if (request.resolutionNotes() != null) {
            alert.setResolutionNotes(request.resolutionNotes());
        }
        ThreatAlert saved = threatAlertRepository.save(alert);
        eventPublisher.publishEvent(new ThreatAlertUpdatedEvent(saved));
        return saved;
    }
}
