CREATE TABLE IF NOT EXISTS users (
    id SERIAL PRIMARY KEY,
    username VARCHAR(50) NOT NULL UNIQUE,
    password VARCHAR(100) NOT NULL,
    role VARCHAR(20) NOT NULL DEFAULT 'USER',
    is_locked BOOLEAN NOT NULL DEFAULT FALSE,
    CONSTRAINT users_role_check CHECK (role IN ('USER', 'ADMIN'))
);

CREATE TABLE IF NOT EXISTS access_logs (
    id SERIAL PRIMARY KEY,
    user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
    login_time TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    ip_address VARCHAR(50),
    status VARCHAR(50) NOT NULL,
    CONSTRAINT access_logs_status_check CHECK (
        status IN ('SUCCESS', 'FAILED', 'FAILED_USER_NOT_FOUND', 'BLOCKED_ATTEMPT', 'ACCOUNT_LOCKED_BY_SYSTEM')
    )
);

CREATE INDEX IF NOT EXISTS access_logs_user_time_idx ON access_logs(user_id, login_time DESC);
CREATE INDEX IF NOT EXISTS access_logs_status_time_idx ON access_logs(status, login_time DESC);
CREATE INDEX IF NOT EXISTS access_logs_ip_time_idx ON access_logs(ip_address, login_time DESC);

CREATE TABLE IF NOT EXISTS threat_alerts (
    id SERIAL PRIMARY KEY,
    user_id INTEGER REFERENCES users(id),
    reason VARCHAR(255),
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    severity VARCHAR(20) NOT NULL DEFAULT 'HIGH',
    status VARCHAR(30) NOT NULL DEFAULT 'OPEN',
    ip_address VARCHAR(50),
    resolved_by VARCHAR(50),
    resolved_at TIMESTAMP,
    resolution_notes VARCHAR(2000),
    CONSTRAINT threat_alerts_severity_check CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    CONSTRAINT threat_alerts_status_check CHECK (
        status IN ('OPEN', 'INVESTIGATING', 'RESOLVED', 'FALSE_POSITIVE')
    )
);

CREATE INDEX IF NOT EXISTS threat_alerts_created_at_idx ON threat_alerts(created_at DESC);
CREATE INDEX IF NOT EXISTS threat_alerts_status_idx ON threat_alerts(status);
