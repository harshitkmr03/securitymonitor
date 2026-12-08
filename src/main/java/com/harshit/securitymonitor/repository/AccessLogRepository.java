package com.harshit.securitymonitor.repository;

import com.harshit.securitymonitor.entity.AccessLog;
import com.harshit.securitymonitor.entity.AccessStatus;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.time.LocalDateTime;
import java.util.List;

@Repository
public interface AccessLogRepository extends JpaRepository<AccessLog, Integer>,
        JpaSpecificationExecutor<AccessLog> {

    long countByUserIdAndStatus(Integer userId, AccessStatus status);

    List<AccessLog> findByUserId(Integer userId);

    long countByUserIdAndStatusAndLoginTimeAfter(Integer userId, AccessStatus status, LocalDateTime after);

    @Query(value = """
            SELECT date_trunc('hour', login_time) AS bucket,
                   COUNT(*) FILTER (WHERE status = 'SUCCESS') AS successes,
                   COUNT(*) FILTER (WHERE status IN ('FAILED', 'FAILED_USER_NOT_FOUND')) AS failures,
                   COUNT(*) FILTER (WHERE status IN ('BLOCKED_ATTEMPT', 'ACCOUNT_LOCKED_BY_SYSTEM')) AS blocked
            FROM access_logs
            WHERE login_time >= :since
            GROUP BY bucket
            ORDER BY bucket
            """, nativeQuery = true)
    List<Object[]> findHourlyLoginCounts(@Param("since") LocalDateTime since);

    @Query(value = """
            SELECT COUNT(*) FILTER (WHERE status = 'SUCCESS') AS successes,
                   COUNT(*) FILTER (WHERE status IN ('FAILED', 'FAILED_USER_NOT_FOUND')) AS failures,
                   COUNT(*) FILTER (WHERE status IN ('BLOCKED_ATTEMPT', 'ACCOUNT_LOCKED_BY_SYSTEM')) AS blocked
            FROM access_logs
            WHERE login_time >= :since
            """, nativeQuery = true)
    Object[] countRecentLogins(@Param("since") LocalDateTime since);

    @Query(value = """
            SELECT ip_address, COUNT(*) AS attempts
            FROM access_logs
            WHERE login_time >= :since
              AND status IN ('FAILED', 'FAILED_USER_NOT_FOUND', 'BLOCKED_ATTEMPT')
              AND ip_address IS NOT NULL
            GROUP BY ip_address
            ORDER BY attempts DESC
            LIMIT 10
            """, nativeQuery = true)
    List<Object[]> findTopOffendingIps(@Param("since") LocalDateTime since);
}
