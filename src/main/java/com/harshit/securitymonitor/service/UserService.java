package com.harshit.securitymonitor.service;

import com.harshit.securitymonitor.entity.AccessLog;
import com.harshit.securitymonitor.entity.AccessStatus;
import com.harshit.securitymonitor.entity.Role;
import com.harshit.securitymonitor.entity.ThreatAlert;
import com.harshit.securitymonitor.entity.User;
import com.harshit.securitymonitor.exception.ApiException;
import com.harshit.securitymonitor.jwt.JwtUtil;
import com.harshit.securitymonitor.repository.AccessLogRepository;
import com.harshit.securitymonitor.repository.ThreatAlertRepository;
import com.harshit.securitymonitor.repository.UserRepository;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.CommandLineRunner;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;

@Service
public class UserService implements CommandLineRunner {

    private final UserRepository userRepository;
    private final AccessLogRepository accessLogRepository;
    private final ThreatAlertRepository threatAlertRepository;
    private final JwtUtil jwtUtil;
    private final PasswordEncoder passwordEncoder;

    @Value("${security.bootstrap-admin.username:}")
    private String bootstrapAdminUsername;
    @Value("${security.bootstrap-admin.password:}")
    private String bootstrapAdminPassword;
    @Value("${security.bruteforce.max-attempts:3}")
    private int maxFailedAttempts;
    @Value("${security.bruteforce.window-minutes:5}")
    private long failedAttemptWindowMinutes;

    public UserService(UserRepository userRepository,
                       AccessLogRepository accessLogRepository,
                       ThreatAlertRepository threatAlertRepository,
                       JwtUtil jwtUtil,
                       PasswordEncoder passwordEncoder) {
        this.userRepository = userRepository;
        this.accessLogRepository = accessLogRepository;
        this.threatAlertRepository = threatAlertRepository;
        this.jwtUtil = jwtUtil;
        this.passwordEncoder = passwordEncoder;
    }

    public User register(User user) {
        if (userRepository.findByUsername(user.getUsername()).isPresent()) {
            throw new ApiException(HttpStatus.CONFLICT, "Username already exists");
        }

        user.setPassword(passwordEncoder.encode(user.getPassword()));
        user.setRole(Role.USER);
        user.setIsLocked(false);
        try {
            return userRepository.save(user);
        } catch (DataIntegrityViolationException exception) {
            throw new ApiException(HttpStatus.CONFLICT, "Username already exists");
        }
    }

    public String login(String username, String password, String ip) {
        User user = userRepository.findByUsername(username).orElse(null);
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

                AccessLog lockEvent = saveLog(user.getId(), ip, AccessStatus.ACCOUNT_LOCKED_BY_SYSTEM);
                ThreatAlert alert = new ThreatAlert();
                alert.setUserId(user.getId());
                alert.setReason("Account locked after " + maxFailedAttempts
                        + " failed login attempts within " + failedAttemptWindowMinutes + " minutes");
                alert.setSeverity(ThreatAlert.SEVERITY_HIGH);
                alert.setStatus(ThreatAlert.STATUS_OPEN);
                alert.setIpAddress(ip);
                alert.setCreatedAt(lockEvent.getLoginTime());
                threatAlertRepository.save(alert);
                throw new ApiException(HttpStatus.LOCKED, "Account is locked after repeated failed logins.");
            }
            throw new ApiException(HttpStatus.UNAUTHORIZED, "Invalid username or password");
        }

        saveLog(user.getId(), ip, AccessStatus.SUCCESS);
        return jwtUtil.generateToken(username, user.getRole().name());
    }

    private AccessLog saveLog(Integer userId, String ip, AccessStatus status) {
        AccessLog log = new AccessLog();
        log.setUserId(userId);
        log.setIpAddress(ip);
        log.setStatus(status);
        log.setLoginTime(LocalDateTime.now());
        return accessLogRepository.save(log);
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
            userRepository.save(admin);
        }
    }
}
