package com.harshit.securitymonitor.event;

import com.harshit.securitymonitor.entity.AccessLog;
import com.harshit.securitymonitor.entity.ThreatAlert;

public final class SecurityEvents {

    private SecurityEvents() {}

    public record AccessLogRecordedEvent(AccessLog accessLog) {}

    public record ThreatAlertCreatedEvent(ThreatAlert threatAlert) {}

    public record ThreatAlertUpdatedEvent(ThreatAlert threatAlert) {}
}
