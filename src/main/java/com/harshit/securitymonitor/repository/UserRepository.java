package com.harshit.securitymonitor.repository;

import com.harshit.securitymonitor.entity.User;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;

import java.util.Optional;

public interface UserRepository extends JpaRepository<User, Integer> {

    Optional<User> findByUsername(String username);
    long countByIsLockedTrue();
    Page<User> findAllByOrderByUsernameAsc(Pageable pageable);
}
