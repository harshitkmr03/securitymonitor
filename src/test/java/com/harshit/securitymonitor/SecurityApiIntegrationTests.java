package com.harshit.securitymonitor;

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
import com.harshit.securitymonitor.service.UserService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.web.servlet.MockMvc;

import java.time.LocalDateTime;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
class SecurityApiIntegrationTests {

    @Autowired private MockMvc mockMvc;
    @Autowired private UserRepository userRepository;
    @Autowired private AccessLogRepository accessLogRepository;
    @Autowired private ThreatAlertRepository threatAlertRepository;
    @Autowired private UserService userService;
    @Autowired private JwtUtil jwtUtil;
    @Autowired private PasswordEncoder passwordEncoder;

    private User user;
    private User admin;

    @BeforeEach
    void setUp() {
        accessLogRepository.deleteAll();
        threatAlertRepository.deleteAll();
        userRepository.deleteAll();
        user = saveUser("normal-user", Role.USER);
        admin = saveUser("administrator", Role.ADMIN);
    }

    @Test
    void registrationAlwaysCreatesUserRoleAndRejectsDuplicateNames() throws Exception {
        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON_VALUE)
                        .content("""
                                {"username":"new-user","password":"password123"}
                                """))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.username").value("new-user"));

        assertThat(userRepository.findByUsername("new-user").orElseThrow().getRole()).isEqualTo(Role.USER);

        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON_VALUE)
                        .content("""
                                {"username":"new-user","password":"password123"}
                                """))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.status").value(409));
    }

    @Test
    void loginIssuesRoleAwareTokenAndUnknownUsersAreLogged() throws Exception {
        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON_VALUE)
                        .content("""
                                {"username":"normal-user","password":"password123"}
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.token").isNotEmpty());

        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON_VALUE)
                        .content("""
                                {"username":"missing-user","password":"password123"}
                                """))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.status").value(401));

        assertThat(accessLogRepository.findAll())
                .anyMatch(log -> log.getStatus() == AccessStatus.FAILED_USER_NOT_FOUND);
    }

    @Test
    void repeatedFailuresLockUserAndCreateOneAlert() {
        for (int attempt = 0; attempt < 2; attempt++) {
            assertThatThrownBy(() -> userService.login("normal-user", "bad-password", "127.0.0.1"))
                    .isInstanceOf(ApiException.class);
        }

        assertThat(userRepository.findById(user.getId()).orElseThrow().getIsLocked()).isFalse();
        assertThatThrownBy(() -> userService.login("normal-user", "bad-password", "127.0.0.1"))
                .isInstanceOf(ApiException.class)
                .hasMessageContaining("locked");

        assertThat(userRepository.findById(user.getId()).orElseThrow().getIsLocked()).isTrue();
        assertThat(accessLogRepository.findAll())
                .anyMatch(log -> log.getStatus() == AccessStatus.ACCOUNT_LOCKED_BY_SYSTEM);
        assertThat(threatAlertRepository.countByStatus(ThreatAlert.STATUS_OPEN)).isEqualTo(1);
        assertThatThrownBy(() -> userService.login("normal-user", "password123", "127.0.0.1"))
                .isInstanceOf(ApiException.class)
                .hasMessageContaining("locked");
    }

    @Test
    void roleAccessIsRestrictedAndPersonalLogsAreScoped() throws Exception {
        saveLog(user.getId(), AccessStatus.SUCCESS, "10.0.0.1");
        saveLog(admin.getId(), AccessStatus.FAILED, "10.0.0.2");
        String userToken = token(user);
        String adminToken = token(admin);

        mockMvc.perform(get("/api/logs").header("Authorization", bearer(userToken)))
                .andExpect(status().isForbidden());
        mockMvc.perform(get("/api/threats").header("Authorization", bearer(userToken)))
                .andExpect(status().isForbidden());
        mockMvc.perform(get("/api/admin/users").header("Authorization", bearer(userToken)))
                .andExpect(status().isForbidden());
        mockMvc.perform(get("/api/my/logs").header("Authorization", bearer(userToken)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(1))
                .andExpect(jsonPath("$.content[0].userId").value(user.getId().intValue()));

        mockMvc.perform(get("/api/logs").header("Authorization", bearer(adminToken)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(2));
        mockMvc.perform(get("/api/threats").header("Authorization", bearer(adminToken)))
                .andExpect(status().isOk());
        mockMvc.perform(get("/api/admin/users").header("Authorization", bearer(adminToken)))
                .andExpect(status().isOk());
        mockMvc.perform(get("/api/logs"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void logFilteringAndPaginationAreApplied() throws Exception {
        saveLog(user.getId(), AccessStatus.SUCCESS, "192.0.2.1");
        saveLog(user.getId(), AccessStatus.FAILED, "192.0.2.2");
        saveLog(admin.getId(), AccessStatus.SUCCESS, "192.0.2.1");

        mockMvc.perform(get("/api/logs")
                        .header("Authorization", bearer(token(admin)))
                        .param("status", "SUCCESS")
                        .param("ipAddress", "192.0.2.1")
                        .param("page", "0")
                        .param("size", "1"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(2))
                .andExpect(jsonPath("$.size").value(1))
                .andExpect(jsonPath("$.content[0].status").value("SUCCESS"));
    }

    @Test
    void administratorsCanTriageAndResolveThreats() throws Exception {
        ThreatAlert alert = new ThreatAlert();
        alert.setUserId(user.getId());
        alert.setReason("Brute-force detection");
        alert.setCreatedAt(LocalDateTime.now());
        alert.setStatus(ThreatAlert.STATUS_OPEN);
        alert.setSeverity(ThreatAlert.SEVERITY_HIGH);
        alert = threatAlertRepository.save(alert);

        mockMvc.perform(patch("/api/threats/{id}", String.valueOf(alert.getId()))
                        .header("Authorization", bearer(token(admin)))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"status":"RESOLVED","resolutionNotes":"Reviewed and closed"}
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("RESOLVED"))
                .andExpect(jsonPath("$.resolvedBy").value("administrator"))
                .andExpect(jsonPath("$.resolutionNotes").value("Reviewed and closed"))
                .andExpect(jsonPath("$.resolvedAt").isNotEmpty());

        mockMvc.perform(post("/api/admin/users/{id}/unlock", String.valueOf(user.getId()))
                        .header("Authorization", bearer(token(admin))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.isLocked").value(false));
    }

    @Test
    void publicUiAndSwaggerEndpointsAreAccessibleWithoutAuth() throws Exception {
        mockMvc.perform(get("/"))
                .andExpect(status().is3xxRedirection());
        mockMvc.perform(get("/index.html"))
                .andExpect(status().isOk());
        mockMvc.perform(get("/styles.css"))
                .andExpect(status().isOk());
        mockMvc.perform(get("/app.js"))
                .andExpect(status().isOk());
        mockMvc.perform(get("/swagger-ui.html"))
                .andExpect(status().is3xxRedirection());
        mockMvc.perform(get("/swagger-ui/index.html"))
                .andExpect(status().isOk());
        mockMvc.perform(get("/v3/api-docs"))
                .andExpect(status().isOk());
    }

    private User saveUser(String username, Role role) {
        User entity = new User();
        entity.setUsername(username);
        entity.setPassword(passwordEncoder.encode("password123"));
        entity.setRole(role);
        entity.setIsLocked(false);
        return userRepository.save(entity);
    }

    private void saveLog(Integer userId, AccessStatus status, String ip) {
        AccessLog log = new AccessLog();
        log.setUserId(userId);
        log.setStatus(status);
        log.setIpAddress(ip);
        log.setLoginTime(LocalDateTime.now());
        accessLogRepository.save(log);
    }

    private String token(User entity) {
        return jwtUtil.generateToken(entity.getUsername(), entity.getRole().name());
    }

    private String bearer(String token) {
        return "Bearer " + token;
    }
}
