-- ============================================================================
-- Cloud-Based Vulnerability Assessment Lab — Database Schema
-- Compatible with SQLite (dev) and PostgreSQL (production).
-- Note: SQLAlchemy (backend/models.py) creates these tables automatically
-- via db.create_all(); this file is provided as a human-readable reference
-- and for manual provisioning (e.g. AWS RDS) if desired.
-- ============================================================================

CREATE TABLE IF NOT EXISTS users (
    id              SERIAL PRIMARY KEY,
    username        VARCHAR(64)  NOT NULL UNIQUE,
    email           VARCHAR(120) NOT NULL UNIQUE,
    password_hash   VARCHAR(255) NOT NULL,
    is_active       BOOLEAN      NOT NULL DEFAULT TRUE,
    is_admin        BOOLEAN      NOT NULL DEFAULT FALSE,
    dark_mode       BOOLEAN      NOT NULL DEFAULT FALSE,
    created_at      TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_login_at   TIMESTAMP
);

CREATE TABLE IF NOT EXISTS scans (
    id              SERIAL PRIMARY KEY,
    user_id         INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    target          VARCHAR(255) NOT NULL,
    profile         VARCHAR(50)  NOT NULL,
    nmap_command    VARCHAR(500) NOT NULL,
    status          VARCHAR(20)  NOT NULL DEFAULT 'pending',
    started_at      TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    completed_at    TIMESTAMP,
    raw_xml_path    VARCHAR(500),
    error_message   TEXT,
    os_name         VARCHAR(255),
    os_accuracy     INTEGER,
    overall_risk    VARCHAR(20)
);

CREATE INDEX IF NOT EXISTS idx_scans_user_id ON scans(user_id);
CREATE INDEX IF NOT EXISTS idx_scans_target ON scans(target);

CREATE TABLE IF NOT EXISTS scan_results (
    id              SERIAL PRIMARY KEY,
    scan_id         INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    host            VARCHAR(255) NOT NULL,
    port            INTEGER,
    protocol        VARCHAR(10),
    state           VARCHAR(20),
    service         VARCHAR(100),
    product         VARCHAR(150),
    version         VARCHAR(150),
    extra_info      VARCHAR(255)
);

CREATE INDEX IF NOT EXISTS idx_scan_results_scan_id ON scan_results(scan_id);

CREATE TABLE IF NOT EXISTS vulnerabilities (
    id              SERIAL PRIMARY KEY,
    scan_result_id  INTEGER NOT NULL REFERENCES scan_results(id) ON DELETE CASCADE,
    script_id       VARCHAR(100),
    title           VARCHAR(255) NOT NULL,
    description     TEXT,
    cve_id          VARCHAR(30),
    cvss_score      FLOAT,
    risk_level      VARCHAR(20) NOT NULL DEFAULT 'Info',
    recommendation  TEXT
);

CREATE INDEX IF NOT EXISTS idx_vulnerabilities_scan_result_id ON vulnerabilities(scan_result_id);
CREATE INDEX IF NOT EXISTS idx_vulnerabilities_cve_id ON vulnerabilities(cve_id);

CREATE TABLE IF NOT EXISTS reports (
    id              SERIAL PRIMARY KEY,
    scan_id         INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    format          VARCHAR(10) NOT NULL,
    file_path       VARCHAR(500) NOT NULL,
    generated_at    TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_reports_scan_id ON reports(scan_id);

CREATE TABLE IF NOT EXISTS logs (
    id              SERIAL PRIMARY KEY,
    user_id         INTEGER REFERENCES users(id) ON DELETE SET NULL,
    action          VARCHAR(100) NOT NULL,
    details         TEXT,
    ip_address      VARCHAR(45),
    created_at      TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_logs_user_id ON logs(user_id);
CREATE INDEX IF NOT EXISTS idx_logs_action ON logs(action);
