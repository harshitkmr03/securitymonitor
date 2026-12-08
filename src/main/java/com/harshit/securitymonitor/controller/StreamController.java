package com.harshit.securitymonitor.controller;

import com.harshit.securitymonitor.service.SecurityEventStreamService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.http.MediaType;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

@RestController
@RequestMapping("/api/stream")
@Tag(name = "Live Telemetry", description = "Real-time SSE stream for security operations")
@PreAuthorize("hasRole('ADMIN')")
public class StreamController {

    private final SecurityEventStreamService streamService;

    public StreamController(SecurityEventStreamService streamService) {
        this.streamService = streamService;
    }

    @GetMapping(value = "/events", produces = MediaType.TEXT_EVENT_STREAM_VALUE)
    @Operation(summary = "Subscribe to live access logs and threat alerts (SSE)",
            security = @SecurityRequirement(name = "bearerAuth"))
    public SseEmitter streamEvents() {
        return streamService.subscribe();
    }
}
