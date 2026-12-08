package com.harshit.securitymonitor.controller;

import com.harshit.securitymonitor.entity.Role;
import com.harshit.securitymonitor.entity.User;
import com.harshit.securitymonitor.repository.UserRepository;
import com.harshit.securitymonitor.service.RefreshTokenService;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.data.web.PageableDefault;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.lang.NonNull;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/api/admin")
@PreAuthorize("hasRole('ADMIN')")
public class AdminController {

    private final UserRepository userRepository;
    private final RefreshTokenService refreshTokenService;

    public AdminController(UserRepository userRepository, RefreshTokenService refreshTokenService) {
        this.userRepository = userRepository;
        this.refreshTokenService = refreshTokenService;
    }

    @GetMapping("/users")
    public Page<UserSummary> getUsers(
            @PageableDefault(size = 20, sort = "username", direction = Sort.Direction.ASC) Pageable pageable) {
        return userRepository.findAllByOrderByUsernameAsc(pageable).map(UserSummary::from);
    }

    @PostMapping("/users/{id}/unlock")
    public ResponseEntity<UserSummary> unlockUser(@PathVariable @NonNull Integer id) {
        User user = userRepository.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "User not found"));
        user.setIsLocked(false);
        return ResponseEntity.ok(UserSummary.from(userRepository.save(user)));
    }

    @PostMapping("/users/{id}/lock")
    public ResponseEntity<UserSummary> lockUser(@PathVariable @NonNull Integer id) {
        User user = userRepository.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "User not found"));
        user.setIsLocked(true);
        User saved = userRepository.save(user);
        refreshTokenService.revokeUserSessions(saved);
        return ResponseEntity.ok(UserSummary.from(saved));
    }

    public record UserSummary(Integer id, String username, Role role, Boolean isLocked) {
        private static UserSummary from(User user) {
            return new UserSummary(user.getId(), user.getUsername(), user.getRole(), user.getIsLocked());
        }
    }
}
