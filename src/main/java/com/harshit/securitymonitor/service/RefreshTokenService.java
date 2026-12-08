package com.harshit.securitymonitor.service;

import com.harshit.securitymonitor.entity.RefreshToken;
import com.harshit.securitymonitor.entity.User;
import com.harshit.securitymonitor.exception.ApiException;
import com.harshit.securitymonitor.repository.RefreshTokenRepository;
import com.harshit.securitymonitor.repository.UserRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.LocalDateTime;
import java.util.Base64;
import java.util.HexFormat;

@Service
public class RefreshTokenService {

    private static final Logger log = LoggerFactory.getLogger(RefreshTokenService.class);
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private final RefreshTokenRepository refreshTokenRepository;
    private final UserRepository userRepository;

    @Value("${jwt.refresh-expiration-ms:604800000}")
    private long refreshExpirationMs;

    public RefreshTokenService(RefreshTokenRepository refreshTokenRepository, UserRepository userRepository) {
        this.refreshTokenRepository = refreshTokenRepository;
        this.userRepository = userRepository;
    }

    @Transactional
    public String issue(User user, String ipAddress) {
        byte[] bytes = new byte[48];
        SECURE_RANDOM.nextBytes(bytes);
        String rawToken = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);

        RefreshToken entity = new RefreshToken();
        entity.setUserId(user.getId());
        entity.setTokenHash(sha256Hex(rawToken));
        LocalDateTime now = LocalDateTime.now();
        entity.setCreatedAt(now);
        entity.setExpiresAt(now.plusNanos(refreshExpirationMs * 1_000_000L));
        entity.setRevoked(false);
        entity.setIpAddress(ipAddress);
        refreshTokenRepository.save(entity);
        return rawToken;
    }

    @Transactional(noRollbackFor = ApiException.class)
    public RotationResult rotate(String rawToken, String ipAddress) {
        String hash = sha256Hex(rawToken);
        RefreshToken existing = refreshTokenRepository.findByTokenHash(hash)
                .orElseThrow(() -> new ApiException(HttpStatus.UNAUTHORIZED, "Invalid refresh token"));

        User user = userRepository.findById(existing.getUserId())
                .orElseThrow(() -> new ApiException(HttpStatus.UNAUTHORIZED, "User no longer exists"));

        if (Boolean.TRUE.equals(existing.getRevoked())) {
            // Token reuse detected: revoke all active sessions for this user.
            log.warn("Refresh token reuse detected for userId={}; revoking all sessions", user.getId());
            revokeUserSessions(user);
            throw new ApiException(HttpStatus.UNAUTHORIZED, "Refresh token was already revoked");
        }

        if (existing.getExpiresAt().isBefore(LocalDateTime.now())) {
            existing.setRevoked(true);
            refreshTokenRepository.save(existing);
            throw new ApiException(HttpStatus.UNAUTHORIZED, "Refresh token has expired");
        }

        if (Boolean.TRUE.equals(user.getIsLocked())) {
            revokeUserSessions(user);
            throw new ApiException(HttpStatus.LOCKED, "Account is locked. Please contact an administrator.");
        }

        existing.setRevoked(true);
        refreshTokenRepository.save(existing);

        String nextRefreshToken = issue(user, ipAddress);
        return new RotationResult(user, nextRefreshToken);
    }

    @Transactional
    public void revokeByRawTokenAndBumpVersion(String rawToken) {
        if (rawToken == null || rawToken.isBlank()) {
            return;
        }
        refreshTokenRepository.findByTokenHash(sha256Hex(rawToken)).ifPresent(token -> {
            token.setRevoked(true);
            refreshTokenRepository.save(token);
            userRepository.findById(token.getUserId()).ifPresent(this::revokeUserSessions);
        });
    }

    @Transactional
    public void revokeUserSessions(User user) {
        refreshTokenRepository.revokeAllActiveByUserId(user.getId());
        int nextVersion = (user.getTokenVersion() != null ? user.getTokenVersion() : 0) + 1;
        user.setTokenVersion(nextVersion);
        userRepository.save(user);
    }

    private static String sha256Hex(String value) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hashed = digest.digest(value.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hashed);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    public record RotationResult(User user, String refreshToken) {}
}
