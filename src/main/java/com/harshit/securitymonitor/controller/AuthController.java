package com.harshit.securitymonitor.controller;

import com.harshit.securitymonitor.dto.AuthDtos.AuthResponse;
import com.harshit.securitymonitor.dto.AuthDtos.DemoStatusResponse;
import com.harshit.securitymonitor.dto.AuthDtos.LogoutRequest;
import com.harshit.securitymonitor.dto.AuthDtos.RefreshRequest;
import com.harshit.securitymonitor.dto.AuthDtos.RegisterResponse;
import com.harshit.securitymonitor.dto.LoginRequest;
import com.harshit.securitymonitor.dto.RegisterRequest;
import com.harshit.securitymonitor.entity.User;
import com.harshit.securitymonitor.service.RefreshTokenService;
import com.harshit.securitymonitor.service.UserService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RestController
@RequestMapping("/api/auth")
@Tag(name = "Authentication", description = "Registration, login, token refresh, logout, and demo access")
public class AuthController {

    private final UserService userService;
    private final RefreshTokenService refreshTokenService;

    @Value("${security.demo.enabled:false}")
    private boolean demoEnabled;

    public AuthController(UserService userService, RefreshTokenService refreshTokenService) {
        this.userService = userService;
        this.refreshTokenService = refreshTokenService;
    }

    @PostMapping("/register")
    @Operation(summary = "Register a new standard USER account")
    public ResponseEntity<RegisterResponse> register(@Valid @RequestBody RegisterRequest request) {
        User user = new User();
        user.setUsername(request.getUsername());
        user.setPassword(request.getPassword());

        User registeredUser = userService.register(user);
        return ResponseEntity.status(HttpStatus.CREATED)
                .body(new RegisterResponse(
                        registeredUser.getId(),
                        registeredUser.getUsername(),
                        registeredUser.getRole().name(),
                        "User registered successfully"
                ));
    }

    @PostMapping("/login")
    @Operation(summary = "Authenticate and receive access + refresh tokens")
    public ResponseEntity<AuthResponse> login(@Valid @RequestBody LoginRequest request,
                                              HttpServletRequest httpServletRequest) {
        AuthResponse response = userService.authenticate(
                request.getUsername(), request.getPassword(), httpServletRequest.getRemoteAddr());
        return ResponseEntity.ok(response);
    }

    @PostMapping("/refresh")
    @Operation(summary = "Rotate a refresh token for a new access + refresh token pair")
    public ResponseEntity<AuthResponse> refresh(@Valid @RequestBody RefreshRequest request,
                                                HttpServletRequest httpServletRequest) {
        return ResponseEntity.ok(userService.refresh(request.refreshToken(), httpServletRequest.getRemoteAddr()));
    }

    @PostMapping("/logout")
    @Operation(summary = "Revoke the provided refresh token and invalidate existing access tokens")
    public ResponseEntity<Map<String, String>> logout(@RequestBody(required = false) LogoutRequest request) {
        if (request != null && request.refreshToken() != null) {
            refreshTokenService.revokeByRawTokenAndBumpVersion(request.refreshToken());
        }
        return ResponseEntity.ok(Map.of("message", "Logged out"));
    }

    @GetMapping("/demo/status")
    @Operation(summary = "Check whether interactive demo login is enabled")
    public ResponseEntity<DemoStatusResponse> demoStatus() {
        return ResponseEntity.ok(new DemoStatusResponse(demoEnabled));
    }

    @PostMapping("/demo/login")
    @Operation(summary = "Sign in as a seeded demo USER or ADMIN when demo mode is enabled")
    public ResponseEntity<AuthResponse> demoLogin(@RequestParam(defaultValue = "USER") String role,
                                                  HttpServletRequest httpServletRequest) {
        return ResponseEntity.ok(userService.demoLogin(role, httpServletRequest.getRemoteAddr()));
    }
}
