package com.harshit.securitymonitor.config;

import com.harshit.securitymonitor.entity.AccessLog;
import com.harshit.securitymonitor.entity.AccessStatus;
import com.harshit.securitymonitor.entity.Role;
import com.harshit.securitymonitor.entity.ThreatAlert;
import com.harshit.securitymonitor.entity.User;
import com.harshit.securitymonitor.repository.AccessLogRepository;
import com.harshit.securitymonitor.repository.ThreatAlertRepository;
import com.harshit.securitymonitor.repository.UserRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.SmartInitializingSingleton;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.LocalDateTime;
import java.util.List;

@Component
public class DemoDataSeeder implements SmartInitializingSingleton {

    private static final Logger log = LoggerFactory.getLogger(DemoDataSeeder.class);

    public static final String DEMO_ADMIN_USERNAME = "demo-admin";
    public static final String DEMO_USER_USERNAME = "demo-user";

    private final UserRepository userRepository;
    private final AccessLogRepository accessLogRepository;
    private final ThreatAlertRepository threatAlertRepository;
    private final PasswordEncoder passwordEncoder;
    private final TransactionTemplate transactionTemplate;

    @Value("${security.demo.enabled:false}")
    private boolean demoEnabled;

    public DemoDataSeeder(UserRepository userRepository,
                          AccessLogRepository accessLogRepository,
                          ThreatAlertRepository threatAlertRepository,
                          PasswordEncoder passwordEncoder,
                          TransactionTemplate transactionTemplate) {
        this.userRepository = userRepository;
        this.accessLogRepository = accessLogRepository;
        this.threatAlertRepository = threatAlertRepository;
        this.passwordEncoder = passwordEncoder;
        this.transactionTemplate = transactionTemplate;
    }

    @Override
    public void afterSingletonsInstantiated() {
        if (!demoEnabled) {
            return;
        }
        transactionTemplate.executeWithoutResult(status -> seedDemoData());
    }

    private void seedDemoData() {
        if (userRepository.findByUsername(DEMO_ADMIN_USERNAME).isPresent()) {
            return;
        }

        User demoAdmin = createUser(DEMO_ADMIN_USERNAME, "DemoAdmin#2026", Role.ADMIN, false);
        User demoUser = createUser(DEMO_USER_USERNAME, "DemoUser#2026", Role.USER, false);
        User lockedAnalyst = createUser("locked-analyst", "LockedUser#2026", Role.USER, true);
        User serviceBot = createUser("svc-billing", "ServiceBot#2026", Role.USER, false);

        LocalDateTime now = LocalDateTime.now();

        List<AccessLog> logs = List.of(
                log(demoAdmin.getId(), now.minusHours(12), "10.24.8.15", AccessStatus.SUCCESS),
                log(demoUser.getId(), now.minusHours(10), "192.0.2.44", AccessStatus.SUCCESS),
                log(serviceBot.getId(), now.minusHours(8), "10.24.8.22", AccessStatus.SUCCESS),
                log(lockedAnalyst.getId(), now.minusHours(5).minusMinutes(4), "198.51.100.77", AccessStatus.FAILED),
                log(lockedAnalyst.getId(), now.minusHours(5).minusMinutes(3), "198.51.100.77", AccessStatus.FAILED),
                log(lockedAnalyst.getId(), now.minusHours(5).minusMinutes(2), "198.51.100.77", AccessStatus.FAILED),
                log(lockedAnalyst.getId(), now.minusHours(5).minusMinutes(2), "198.51.100.77", AccessStatus.ACCOUNT_LOCKED_BY_SYSTEM),
                log(lockedAnalyst.getId(), now.minusHours(4), "198.51.100.77", AccessStatus.BLOCKED_ATTEMPT),
                log(null, now.minusHours(3), "203.0.113.99", AccessStatus.FAILED_USER_NOT_FOUND),
                log(null, now.minusHours(2), "203.0.113.99", AccessStatus.FAILED_USER_NOT_FOUND),
                log(demoUser.getId(), now.minusHours(1), "203.0.113.42", AccessStatus.FAILED),
                log(demoUser.getId(), now.minusMinutes(25), "192.0.2.44", AccessStatus.SUCCESS)
        );
        accessLogRepository.saveAll(logs);

        ThreatAlert openAlert = new ThreatAlert();
        openAlert.setUserId(lockedAnalyst.getId());
        openAlert.setReason("Account locked after 3 failed login attempts within 5 minutes");
        openAlert.setSeverity(ThreatAlert.SEVERITY_HIGH);
        openAlert.setStatus(ThreatAlert.STATUS_OPEN);
        openAlert.setIpAddress("198.51.100.77");
        openAlert.setCreatedAt(now.minusHours(5));

        ThreatAlert investigatingAlert = new ThreatAlert();
        investigatingAlert.setUserId(demoUser.getId());
        investigatingAlert.setReason("Repeated login failures from unfamiliar external IP");
        investigatingAlert.setSeverity(ThreatAlert.SEVERITY_MEDIUM);
        investigatingAlert.setStatus(ThreatAlert.STATUS_INVESTIGATING);
        investigatingAlert.setIpAddress("203.0.113.42");
        investigatingAlert.setCreatedAt(now.minusHours(1));

        ThreatAlert resolvedAlert = new ThreatAlert();
        resolvedAlert.setUserId(serviceBot.getId());
        resolvedAlert.setReason("Automated service credential rotation mismatch");
        resolvedAlert.setSeverity(ThreatAlert.SEVERITY_LOW);
        resolvedAlert.setStatus(ThreatAlert.STATUS_RESOLVED);
        resolvedAlert.setIpAddress("10.24.8.22");
        resolvedAlert.setCreatedAt(now.minusHours(9));
        resolvedAlert.setResolvedBy(DEMO_ADMIN_USERNAME);
        resolvedAlert.setResolvedAt(now.minusHours(8));
        resolvedAlert.setResolutionNotes("Confirmed planned key rotation with platform team.");

        threatAlertRepository.saveAll(List.of(openAlert, investigatingAlert, resolvedAlert));
        log.info("Seeded SecurityMonitor demo dataset (users, 24h access logs, threat alerts)");
    }

    private User createUser(String username, String rawPassword, Role role, boolean locked) {
        User user = new User();
        user.setUsername(username);
        user.setPassword(passwordEncoder.encode(rawPassword));
        user.setRole(role);
        user.setIsLocked(locked);
        user.setTokenVersion(0);
        return userRepository.save(user);
    }

    private AccessLog log(Integer userId, LocalDateTime time, String ip, AccessStatus status) {
        AccessLog entry = new AccessLog();
        entry.setUserId(userId);
        entry.setLoginTime(time);
        entry.setIpAddress(ip);
        entry.setStatus(status);
        return entry;
    }
}
