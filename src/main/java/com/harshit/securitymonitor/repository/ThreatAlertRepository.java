package com.harshit.securitymonitor.repository;

import com.harshit.securitymonitor.entity.ThreatAlert;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;

public interface ThreatAlertRepository extends JpaRepository<ThreatAlert, Integer> {
    Page<ThreatAlert> findAllByOrderByCreatedAtDesc(Pageable pageable);
    long countByStatus(String status);
}
