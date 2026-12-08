package com.harshit.securitymonitor.dto;

import jakarta.validation.constraints.NotBlank;

public final class AuthDtos {

    private AuthDtos() {}

    public record RegisterResponse(
            Integer id,
            String username,
            String role,
            String message
    ) {}

    public record AuthResponse(
            String token,
            String refreshToken,
            String tokenType,
            long expiresInMs,
            String username,
            String role,
            String message
    ) {}

    public record RefreshRequest(
            @NotBlank(message = "refreshToken is required")
            String refreshToken
    ) {}

    public record LogoutRequest(
            String refreshToken
    ) {}

    public record DemoStatusResponse(
            boolean enabled
    ) {}

    public record ThreatSummaryResponse(
            Integer threatId,
            String riskLevel,
            int recentFailures,
            int distinctIps,
            boolean accountLocked,
            String summary,
            String recommendedActions,
            String source
    ) {}
}
