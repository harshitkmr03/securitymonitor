package com.harshit.securitymonitor.controller;

import com.harshit.securitymonitor.entity.User;
import com.harshit.securitymonitor.entity.Role;
import com.harshit.securitymonitor.repository.UserRepository;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.data.web.PageableDefault;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.http.HttpStatus;
import org.springframework.lang.NonNull;

@RestController
@RequestMapping("/api/admin")
@PreAuthorize("hasRole('ADMIN')")
public class AdminController {

    private final UserRepository userRepository;

    public AdminController(UserRepository userRepository) {
        this.userRepository = userRepository;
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

    public record UserSummary(Integer id, String username, Role role, Boolean isLocked) {
        private static UserSummary from(User user) {
            return new UserSummary(user.getId(), user.getUsername(), user.getRole(), user.getIsLocked());
        }
    }
}
