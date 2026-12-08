package com.harshit.securitymonitor.service;

import com.harshit.securitymonitor.config.DemoDataSeeder;
import com.harshit.securitymonitor.dto.AuthDtos.AuthResponse;
import com.harshit.securitymonitor.entity.AccessLog;
import com.harshit.securitymonitor.entity.AccessStatus;
import com.harshit.securitymonitor.entity.Role;
import com.harshit.securitymonitor.entity.ThreatAlert;
import com.harshit.securitymonitor.entity.User;
import com.harshit.securitymonitor.event.SecurityEvents.AccessLogRecordedEvent;
import com.harshit.securitymonitor.event.SecurityEvents.ThreatAlertCreatedEvent;
import com.harshit.securitymonitor.exception.ApiException;
import com.harshit.securitymonitor.jwt.JwtUtil;
import com.harshit.securitymonitor.repository.AccessLogRepository;
import com.harshit.securitymonitor.repository.ThreatAlertRepository;
import com.harshit.securitymonitor.repository.UserRepository;
import io.micrometer.core.instrument.MeterRegistry;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.CommandLineRunner;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.core.annotation.Order;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;

@Service
@Order(10)
public class UserService implements CommandLineRunner {

    private final UserRepository userRepository;
    private final AccessLogRepository accessLogRepository;
    private final ThreatAlertRepository threatAlertRepository;
    private final JwtUtil jwtUtil;
    private final PasswordEncoder passwordEncoder;
    private final RefreshTokenService refreshTokenService;
    private final ApplicationEventPublisher eventPublisher;
    private final MeterRegistry meterRegistry;

    @Value("${security.bootstrap-admin.username:}")
    private String bootstrapAdminUsername;
    @Value("${security.bootstrap-admin.password:}")
    private String bootstrapAdminPassword;
    @Value("${security.bruteforce.max-attempts:3}")
    private int maxFailedAttempts;
    @Value("${security.bruteforce.window-minutes:5}")
    private long failedAttemptWindowMinutes;
    @Value("${security.demo.enabled:false}")
    private boolean demoEnabled;

    public UserService(UserRepository userRepository,
                       AccessLogRepository accessLogRepository,
                       ThreatAlertRepository threatAlertRepository,
                       JwtUtil jwtUtil,
                       PasswordEncoder passwordEncoder,
                       RefreshTokenService refreshTokenService,
                       ApplicationEventPublisher eventPublisher,
                       MeterRegistry meterRegistry) {
        this.userRepository = userRepository;
        this.accessLogRepository = accessLogRepository;
        this.threatAlertRepository = threatAlertRepository;
        this.jwtUtil = jwtUtil;
        this.passwordEncoder = passwordEncoder;
        this.refreshTokenService = refreshTokenService;
        this.eventPublisher = eventPublisher;
        this.meterRegistry = meterRegistry;
    }

    public User register(User user) {
        if (userRepository.findByUsername(user.getUsername()).isPresent()) {
            throw new ApiException(HttpStatus.CONFLICT, "Username already exists");
        }

        user.setPassword(passwordEncoder.encode(user.getPassword()));
        user.setRole(Role.USER);
        user.setIsLocked(false);
        user.setTokenVersion(0);
        try {
            return userRepository.save(user);
        } catch (DataIntegrityViolationException exception) {
            throw new ApiException(HttpStatus.CONFLICT, "Username already exists");
        }
    }

    @Transactional(noRollbackFor = ApiException.class)
    public String login(String username, String password, String ip) {
        return authenticate(username, password, ip).token();
    }

    @Transactional(noRollbackFor = ApiException.class)
    public AuthResponse authenticate(String username, String password, String ip) {
        User user = userRepository.findByUsernameForUpdate(username).orElse(null);
        if (user == null) {
            saveLog(null, ip, AccessStatus.FAILED_USER_NOT_FOUND);
            throw new ApiException(HttpStatus.UNAUTHORIZED, "Invalid username or password");
        }

        if (Boolean.TRUE.equals(user.getIsLocked())) {
            saveLog(user.getId(), ip, AccessStatus.BLOCKED_ATTEMPT);
            throw new ApiException(HttpStatus.LOCKED, "Account is locked. Please contact an administrator.");
        }

        if (!passwordEncoder.matches(password, user.getPassword())) {
            saveLog(user.getId(), ip, AccessStatus.FAILED);
            LocalDateTime windowStart = LocalDateTime.now().minusMinutes(failedAttemptWindowMinutes);
            long failures = accessLogRepository.countByUserIdAndStatusAndLoginTimeAfter(
                    user.getId(), AccessStatus.FAILED, windowStart);
            if (failures >= maxFailedAttempts) {
                user.setIsLocked(true);
                userRepository.save(user);
                refreshTokenService.revokeUserSessions(user);

                AccessLog lockEvent = saveLog(user.getId(), ip, AccessStatus.ACCOUNT_LOCKED_BY_SYSTEM);
                ThreatAlert alert = new ThreatAlert();
                alert.setUserId(user.getId());
                alert.setReason("Account locked after " + maxFailedAttempts
                        + " failed login attempts within " + failedAttemptWindowMinutes + " minutes");
                alert.setSeverity(ThreatAlert.SEVERITY_HIGH);
                alert.setStatus(ThreatAlert.STATUS_OPEN);
                alert.setIpAddress(ip);
                alert.setCreatedAt(lockEvent.getLoginTime());
                ThreatAlert savedAlert = threatAlertRepository.save(alert);
                meterRegistry.counter("security.threats.created", "severity", savedAlert.getSeverity()).increment();
                eventPublisher.publishEvent(new ThreatAlertCreatedEvent(savedAlert));
                throw new ApiException(HttpStatus.LOCKED, "Account is locked after repeated failed logins.");
            }
            throw new ApiException(HttpStatus.UNAUTHORIZED, "Invalid username or password");
        }

        saveLog(user.getId(), ip, AccessStatus.SUCCESS);
        return issueTokensForUser(user, ip, "Login successful");
    }

    @Transactional
    public AuthResponse demoLogin(String requestedRole, String ip) {
        if (!demoEnabled) {
            throw new ApiException(HttpStatus.NOT_FOUND, "Demo login is disabled");
        }
        String targetUsername = "ADMIN".equalsIgnoreCase(requestedRole)
                ? DemoDataSeeder.DEMO_ADMIN_USERNAME
                : DemoDataSeeder.DEMO_USER_USERNAME;

        User user = userRepository.findByUsername(targetUsername)
                .orElseThrow(() -> new ApiException(HttpStatus.NOT_FOUND, "Demo account not seeded"));

        if (Boolean.TRUE.equals(user.getIsLocked())) {
            user.setIsLocked(false);
            userRepository.save(user);
        }

        saveLog(user.getId(), ip, AccessStatus.SUCCESS);
        return issueTokensForUser(user, ip, "Demo session started");
    }

    @Transactional(noRollbackFor = ApiException.class)
    public AuthResponse refresh(String rawRefreshToken, String ip) {
        RefreshTokenService.RotationResult rotated = refreshTokenService.rotate(rawRefreshToken, ip);
        User user = rotated.user();
        int version = user.getTokenVersion() != null ? user.getTokenVersion() : 0;
        String accessToken = jwtUtil.generateToken(user.getUsername(), user.getRole().name(), version);
        return new AuthResponse(
                accessToken,
                rotated.refreshToken(),
                "Bearer",
                jwtUtil.getExpirationTimeMs(),
                user.getUsername(),
                user.getRole().name(),
                "Token refreshed"
        );
    }

    private AuthResponse issueTokensForUser(User user, String ip, String message) {
        int version = user.getTokenVersion() != null ? user.getTokenVersion() : 0;
        String accessToken = jwtUtil.generateToken(user.getUsername(), user.getRole().name(), version);
        String refreshToken = refreshTokenService.issue(user, ip);
        return new AuthResponse(
                accessToken,
                refreshToken,
                "Bearer",
                jwtUtil.getExpirationTimeMs(),
                user.getUsername(),
                user.getRole().name(),
                message
        );
    }

    private AccessLog saveLog(Integer userId, String ip, AccessStatus status) {
        AccessLog log = new AccessLog();
        log.setUserId(userId);
        log.setIpAddress(ip);
        log.setStatus(status);
        log.setLoginTime(LocalDateTime.now());
        AccessLog saved = accessLogRepository.save(log);
        meterRegistry.counter("security.login.attempts", "status", status.name()).increment();
        eventPublisher.publishEvent(new AccessLogRecordedEvent(saved));
        return saved;
    }

    @Override
    public void run(String... args) {
        boolean hasUsername = bootstrapAdminUsername != null && !bootstrapAdminUsername.isBlank();
        boolean hasPassword = bootstrapAdminPassword != null && !bootstrapAdminPassword.isBlank();
        if (hasUsername != hasPassword) {
            throw new IllegalStateException(
                    "Both APP_ADMIN_USERNAME and APP_ADMIN_PASSWORD must be set together");
        }
        if (hasUsername && userRepository.findByUsername(bootstrapAdminUsername).isEmpty()) {
            User admin = new User();
            admin.setUsername(bootstrapAdminUsername);
            admin.setPassword(passwordEncoder.encode(bootstrapAdminPassword));
            admin.setRole(Role.ADMIN);
            admin.setIsLocked(false);
            admin.setTokenVersion(0);
            userRepository.save(admin);
        }
    }
}
