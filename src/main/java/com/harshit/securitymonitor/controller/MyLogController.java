package com.harshit.securitymonitor.controller;

import com.harshit.securitymonitor.entity.AccessLog;
import com.harshit.securitymonitor.service.LogService;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.data.web.PageableDefault;
import org.springframework.format.annotation.DateTimeFormat;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.time.LocalDateTime;

@RestController
@RequestMapping("/api/my/logs")
public class MyLogController {

    private final LogService logService;

    public MyLogController(LogService logService) {
        this.logService = logService;
    }

    @GetMapping
    public ResponseEntity<Page<AccessLog>> getMyLogs(
            Authentication authentication,
            @RequestParam(required = false) String status,
            @RequestParam(required = false) String ipAddress,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) LocalDateTime from,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) LocalDateTime to,
            @PageableDefault(size = 20, sort = "loginTime", direction = Sort.Direction.DESC) Pageable pageable) {
        return ResponseEntity.ok(logService.getUserLogs(
                authentication.getName(), status, ipAddress, from, to, pageable));
    }
}
