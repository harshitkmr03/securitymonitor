package com.harshit.securitymonitor.controller;

import com.harshit.securitymonitor.entity.ThreatAlert;
import com.harshit.securitymonitor.service.ThreatService;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Pattern;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.data.web.PageableDefault;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/threats")
@PreAuthorize("hasRole('ADMIN')")
public class ThreatController {

    private final ThreatService threatService;

    public ThreatController(ThreatService threatService) {
        this.threatService = threatService;
    }

    @GetMapping
    public Page<ThreatAlert> getThreats(
            @PageableDefault(size = 20, sort = "createdAt", direction = Sort.Direction.DESC) Pageable pageable) {
        return threatService.getThreats(pageable);
    }

    @PatchMapping("/{id}")
    public ResponseEntity<ThreatAlert> updateThreat(
            @PathVariable Integer id,
            @Valid @RequestBody ThreatUpdateRequest request,
            Authentication authentication) {
        return ResponseEntity.ok(threatService.updateThreat(id, request, authentication.getName()));
    }

    public record ThreatUpdateRequest(
            @Pattern(regexp = "OPEN|INVESTIGATING|RESOLVED|FALSE_POSITIVE",
                    message = "status must be OPEN, INVESTIGATING, RESOLVED, or FALSE_POSITIVE")
            String status,
            @Pattern(regexp = "LOW|MEDIUM|HIGH|CRITICAL",
                    message = "severity must be LOW, MEDIUM, HIGH, or CRITICAL")
            String severity,
            @jakarta.validation.constraints.Size(max = 2000, message = "resolutionNotes must be 2000 characters or fewer")
            String resolutionNotes) {
    }
}
