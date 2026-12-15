"""
[INPUT]: Frozen SQLite SQL from the legacy SQLAlchemy schema at source base 0672e0c.
[OUTPUT]: Supplies migration v1 statements for the 30 legacy tables and 50 explicit indexes.
[POS]: Defines the starting schema for the desktop workspace and legacy import validation.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE endpoint_pairing_sessions (
        id VARCHAR NOT NULL,
        org_id VARCHAR(36),
        pairing_code_hash VARCHAR(64) NOT NULL,
        agent_id VARCHAR(64) NOT NULL,
        device_id VARCHAR(64) NOT NULL,
        hostname VARCHAR(255) NOT NULL,
        os VARCHAR(50) NOT NULL,
        os_version VARCHAR(100) NOT NULL,
        mac VARCHAR(32),
        current_ip VARCHAR(45),
        agent_version VARCHAR(50) NOT NULL,
        status VARCHAR(20) NOT NULL,
        agent_token VARCHAR(128),
        created_at DATETIME NOT NULL,
        expires_at DATETIME NOT NULL,
        consumed_at DATETIME,
        PRIMARY KEY (id)
    )
    """,
    """
    CREATE TABLE organizations (
        id VARCHAR NOT NULL,
        name VARCHAR(200) NOT NULL,
        slug VARCHAR(80) NOT NULL,
        created_at DATETIME NOT NULL,
        updated_at DATETIME NOT NULL,
        PRIMARY KEY (id)
    )
    """,
    """
    CREATE TABLE vulnerabilities (
        id VARCHAR NOT NULL,
        cve_id VARCHAR(30),
        title VARCHAR(255) NOT NULL,
        description TEXT,
        cvss NUMERIC(3, 1) NOT NULL,
        severity VARCHAR(20) NOT NULL,
        exploitability NUMERIC(3, 2) NOT NULL,
        cwe VARCHAR(30),
        PRIMARY KEY (id),
        CHECK (severity IN ('low','medium','high','critical')),
        UNIQUE (cve_id)
    )
    """,
    """
    CREATE TABLE agents (
        id VARCHAR NOT NULL,
        org_id VARCHAR NOT NULL,
        agent_key VARCHAR(255) NOT NULL,
        name VARCHAR(200),
        status VARCHAR(20) NOT NULL,
        token_hash VARCHAR(255) NOT NULL,
        last_seen_at DATETIME,
        created_at DATETIME NOT NULL,
        PRIMARY KEY (id),
        UNIQUE (org_id, agent_key),
        CHECK (status IN ('active','disabled')),
        FOREIGN KEY(org_id) REFERENCES organizations (id)
    )
    """,
    """
    CREATE TABLE auto_scan_configs (
        id VARCHAR NOT NULL,
        org_id VARCHAR NOT NULL,
        scan_name VARCHAR(255) NOT NULL,
        target_cidr VARCHAR(64),
        ports VARCHAR(255) NOT NULL,
        schedule_cron VARCHAR(50) NOT NULL,
        enabled BOOLEAN NOT NULL,
        interval_seconds INTEGER NOT NULL,
        scan_subnet BOOLEAN NOT NULL,
        last_run_at DATETIME,
        created_at DATETIME NOT NULL,
        PRIMARY KEY (id),
        FOREIGN KEY(org_id) REFERENCES organizations (id)
    )
    """,
    """
    CREATE TABLE endpoint_agents (
        id VARCHAR NOT NULL,
        org_id VARCHAR NOT NULL,
        agent_id VARCHAR(64) NOT NULL,
        device_id VARCHAR(64) NOT NULL,
        hostname VARCHAR(255) NOT NULL,
        os VARCHAR(50) NOT NULL,
        os_version VARCHAR(100) NOT NULL,
        mac VARCHAR(32),
        current_ip VARCHAR(45),
        agent_version VARCHAR(50) NOT NULL,
        status VARCHAR(20) NOT NULL,
        agent_token_hash VARCHAR(255) NOT NULL,
        paired_at DATETIME NOT NULL,
        registered_at DATETIME NOT NULL,
        last_heartbeat DATETIME,
        created_at DATETIME NOT NULL,
        updated_at DATETIME NOT NULL,
        PRIMARY KEY (id),
        CONSTRAINT uq_endpoint_agent_org_agent UNIQUE (org_id, agent_id),
        CONSTRAINT ck_endpoint_agent_status CHECK (status IN ('ONLINE','STALE','OFFLINE','UNPAIRED','REVOKED')),
        FOREIGN KEY(org_id) REFERENCES organizations (id)
    )
    """,
    """
    CREATE TABLE forecast_jobs (
        id VARCHAR NOT NULL,
        org_id VARCHAR NOT NULL,
        scenario VARCHAR(50) NOT NULL,
        filename VARCHAR(255),
        status VARCHAR(20) NOT NULL,
        risk_score FLOAT NOT NULL,
        risk_level VARCHAR(20) NOT NULL,
        predicted_tactic VARCHAR(100),
        recommended_action VARCHAR(255) NOT NULL,
        result_json JSON NOT NULL,
        created_at DATETIME NOT NULL,
        PRIMARY KEY (id),
        FOREIGN KEY(org_id) REFERENCES organizations (id)
    )
    """,
    """
    CREATE TABLE legacy_paths (
        id VARCHAR NOT NULL,
        org_id VARCHAR NOT NULL,
        target_asset_id VARCHAR NOT NULL,
        target_hostname VARCHAR(255),
        steps_json JSON NOT NULL,
        hop_count INTEGER NOT NULL,
        path_risk FLOAT NOT NULL,
        impact_usd FLOAT NOT NULL,
        PRIMARY KEY (id),
        FOREIGN KEY(org_id) REFERENCES organizations (id)
    )
    """,
    """
    CREATE TABLE live_devices (
        id VARCHAR NOT NULL,
        org_id VARCHAR NOT NULL,
        hostname VARCHAR(255),
        ip VARCHAR(64) NOT NULL,
        mac VARCHAR(20),
        seen_at DATETIME NOT NULL,
        source VARCHAR(50) NOT NULL,
        PRIMARY KEY (id),
        FOREIGN KEY(org_id) REFERENCES organizations (id)
    )
    """,
    """
    CREATE TABLE live_threats (
        id VARCHAR NOT NULL,
        org_id VARCHAR NOT NULL,
        domain VARCHAR(255) NOT NULL,
        score FLOAT NOT NULL,
        band VARCHAR(20) NOT NULL,
        is_threat BOOLEAN NOT NULL,
        src_ip VARCHAR(64),
        resolved BOOLEAN NOT NULL,
        created_at DATETIME NOT NULL,
        PRIMARY KEY (id),
        FOREIGN KEY(org_id) REFERENCES organizations (id)
    )
    """,
    """
    CREATE TABLE live_tracking_sessions (
        id VARCHAR NOT NULL,
        org_id VARCHAR NOT NULL,
        device_id VARCHAR(64) NOT NULL,
        target_ip VARCHAR(45) NOT NULL,
        target_mac VARCHAR(32),
        target_hostname VARCHAR(255),
        status VARCHAR(24) NOT NULL,
        capture_source VARCHAR(32) NOT NULL,
        status_message VARCHAR(255),
        packet_count INTEGER NOT NULL,
        flow_count INTEGER NOT NULL,
        byte_count BIGINT NOT NULL,
        started_at DATETIME NOT NULL,
        ended_at DATETIME,
        last_event_at DATETIME,
        PRIMARY KEY (id),
        FOREIGN KEY(org_id) REFERENCES organizations (id)
    )
    """,
    """
    CREATE TABLE netconfig_analyses (
        id VARCHAR NOT NULL,
        org_id VARCHAR NOT NULL,
        config_text TEXT NOT NULL,
        issues_json JSON NOT NULL,
        recommendations_json JSON NOT NULL,
        result_json JSON NOT NULL,
        created_at DATETIME NOT NULL,
        PRIMARY KEY (id),
        FOREIGN KEY(org_id) REFERENCES organizations (id)
    )
    """,
    """
    CREATE TABLE network_coverage (
        id VARCHAR NOT NULL,
        org_id VARCHAR NOT NULL,
        cidr VARCHAR(64) NOT NULL,
        ssid VARCHAR(100),
        subnet VARCHAR(64),
        gateway_ip VARCHAR(64),
        label VARCHAR(255),
        status VARCHAR(50) NOT NULL,
        evidence TEXT NOT NULL,
        total_hosts INTEGER NOT NULL,
        discovered_hosts INTEGER NOT NULL,
        device_count INTEGER NOT NULL,
        coverage_pct FLOAT NOT NULL,
        last_seen DATETIME NOT NULL,
        updated_at DATETIME NOT NULL,
        PRIMARY KEY (id),
        FOREIGN KEY(org_id) REFERENCES organizations (id)
    )
    """,
    """
    CREATE TABLE network_devices (
        id VARCHAR NOT NULL,
        org_id VARCHAR NOT NULL,
        name VARCHAR(255),
        label VARCHAR(255),
        hostname VARCHAR(255),
        ip VARCHAR(64) NOT NULL,
        mac VARCHAR(20),
        device_type VARCHAR(50),
        vendor VARCHAR(100),
        status VARCHAR(20) NOT NULL,
        is_gateway BOOLEAN NOT NULL,
        is_self BOOLEAN NOT NULL,
        online BOOLEAN NOT NULL,
        subnet VARCHAR(64),
        subnet_inferred BOOLEAN NOT NULL,
        discovery VARCHAR(50) NOT NULL,
        source_agent_id VARCHAR(100),
        first_seen DATETIME NOT NULL,
        last_seen DATETIME NOT NULL,
        first_scanned_at DATETIME,
        last_scanned_at DATETIME,
        PRIMARY KEY (id),
        FOREIGN KEY(org_id) REFERENCES organizations (id)
    )
    """,
    """
    CREATE TABLE remediation_actions (
        id VARCHAR NOT NULL,
        org_id VARCHAR NOT NULL,
        finding_id VARCHAR,
        kind VARCHAR(50) NOT NULL,
        title VARCHAR(255) NOT NULL,
        description TEXT NOT NULL,
        playbook_yaml TEXT NOT NULL,
        status VARCHAR(20) NOT NULL,
        created_at DATETIME NOT NULL,
        PRIMARY KEY (id),
        FOREIGN KEY(org_id) REFERENCES organizations (id)
    )
    """,
    """
    CREATE TABLE remediations (
        id VARCHAR NOT NULL,
        org_id VARCHAR NOT NULL,
        finding_id VARCHAR,
        asset_vulnerability_id VARCHAR,
        title VARCHAR(255) NOT NULL,
        description TEXT NOT NULL,
        summary TEXT NOT NULL,
        script TEXT NOT NULL,
        playbook TEXT,
        kind VARCHAR(50) NOT NULL,
        status VARCHAR(20) NOT NULL,
        risk_reduction NUMERIC(5, 2),
        generated_by VARCHAR(20) NOT NULL,
        model VARCHAR(60),
        reviewed BOOLEAN NOT NULL,
        details_json JSON,
        created_at DATETIME NOT NULL,
        PRIMARY KEY (id),
        FOREIGN KEY(org_id) REFERENCES organizations (id)
    )
    """,
    """
    CREATE TABLE risk_zones (
        id VARCHAR NOT NULL,
        org_id VARCHAR NOT NULL,
        name VARCHAR(100) NOT NULL,
        kind VARCHAR(20) NOT NULL,
        description TEXT,
        color VARCHAR(20) NOT NULL,
        PRIMARY KEY (id),
        CHECK (kind IN ('dmz','internal','crown_jewel','cloud')),
        FOREIGN KEY(org_id) REFERENCES organizations (id)
    )
    """,
    """
    CREATE TABLE scans (
        id VARCHAR NOT NULL,
        org_id VARCHAR NOT NULL,
        name VARCHAR(255) NOT NULL,
        scan_type VARCHAR(50) NOT NULL,
        target VARCHAR(255) NOT NULL,
        status VARCHAR(20) NOT NULL,
        triggered_by VARCHAR(50),
        started_at DATETIME,
        completed_at DATETIME,
        result_json JSON NOT NULL,
        created_at DATETIME NOT NULL,
        PRIMARY KEY (id),
        FOREIGN KEY(org_id) REFERENCES organizations (id)
    )
    """,
    """
    CREATE TABLE threat_intel (
        id VARCHAR NOT NULL,
        org_id VARCHAR NOT NULL,
        ioc_type VARCHAR(50) NOT NULL,
        ioc_value VARCHAR(1024) NOT NULL,
        source VARCHAR(100) NOT NULL,
        confidence FLOAT NOT NULL,
        first_seen DATETIME NOT NULL,
        last_seen DATETIME NOT NULL,
        PRIMARY KEY (id),
        FOREIGN KEY(org_id) REFERENCES organizations (id)
    )
    """,
    """
    CREATE TABLE url_analyses (
        id VARCHAR NOT NULL,
        org_id VARCHAR NOT NULL,
        url VARCHAR(2048) NOT NULL,
        domain VARCHAR(255) NOT NULL,
        score FLOAT NOT NULL,
        band VARCHAR(20) NOT NULL,
        is_threat BOOLEAN NOT NULL,
        reasons_json JSON NOT NULL,
        ssl_valid BOOLEAN NOT NULL,
        domain_age_days INTEGER,
        result_json JSON,
        created_at DATETIME NOT NULL,
        PRIMARY KEY (id),
        FOREIGN KEY(org_id) REFERENCES organizations (id)
    )
    """,
    """
    CREATE TABLE users (
        id VARCHAR NOT NULL,
        org_id VARCHAR NOT NULL,
        name VARCHAR(120),
        email VARCHAR(255) NOT NULL,
        password_hash VARCHAR(255) NOT NULL,
        role VARCHAR(20) NOT NULL,
        token_version INTEGER,
        created_at DATETIME NOT NULL,
        updated_at DATETIME NOT NULL,
        PRIMARY KEY (id),
        CHECK (role IN ('admin','analyst','viewer')),
        FOREIGN KEY(org_id) REFERENCES organizations (id),
        UNIQUE (email)
    )
    """,
    """
    CREATE TABLE assets (
        id VARCHAR NOT NULL,
        org_id VARCHAR NOT NULL,
        hostname VARCHAR(255),
        ip VARCHAR(64),
        kind VARCHAR(50) NOT NULL,
        zone VARCHAR(50),
        zone_id VARCHAR,
        cvss FLOAT NOT NULL,
        criticality INTEGER NOT NULL,
        dollar_value FLOAT NOT NULL,
        business_value FLOAT NOT NULL,
        status VARCHAR(20) NOT NULL,
        is_crown_jewel BOOLEAN NOT NULL,
        is_internet_exposed BOOLEAN NOT NULL,
        internet_facing BOOLEAN NOT NULL,
        asset_type VARCHAR(20) NOT NULL,
        os VARCHAR(120),
        subnet VARCHAR(64),
        risk_score FLOAT NOT NULL,
        blast_radius_count INTEGER NOT NULL,
        metadata_json JSON,
        created_at DATETIME NOT NULL,
        updated_at DATETIME NOT NULL,
        PRIMARY KEY (id),
        FOREIGN KEY(org_id) REFERENCES organizations (id),
        FOREIGN KEY(zone_id) REFERENCES risk_zones (id)
    )
    """,
    """
    CREATE TABLE live_observations (
        id VARCHAR NOT NULL,
        org_id VARCHAR NOT NULL,
        device_id VARCHAR,
        event_type VARCHAR(50) NOT NULL,
        src_ip VARCHAR(64),
        dst_ip VARCHAR(64),
        dst_port INTEGER,
        protocol VARCHAR(20),
        bytes INTEGER NOT NULL,
        count INTEGER NOT NULL,
        first_seen DATETIME NOT NULL,
        last_seen DATETIME NOT NULL,
        is_suspicious BOOLEAN NOT NULL,
        domain VARCHAR(255),
        url VARCHAR(2048),
        band VARCHAR(20),
        score FLOAT NOT NULL,
        verdict_json JSON NOT NULL,
        source_host VARCHAR(255),
        hit_count INTEGER NOT NULL,
        PRIMARY KEY (id),
        FOREIGN KEY(org_id) REFERENCES organizations (id),
        FOREIGN KEY(device_id) REFERENCES live_devices (id)
    )
    """,
    """
    CREATE TABLE attack_paths (
        id VARCHAR NOT NULL,
        org_id VARCHAR NOT NULL,
        entry_label VARCHAR(255),
        target_asset_id VARCHAR NOT NULL,
        hop_count INTEGER NOT NULL,
        path_risk FLOAT NOT NULL,
        likelihood FLOAT NOT NULL,
        impact_usd FLOAT NOT NULL,
        steps_json JSON NOT NULL,
        created_at DATETIME NOT NULL,
        PRIMARY KEY (id),
        FOREIGN KEY(org_id) REFERENCES organizations (id),
        FOREIGN KEY(target_asset_id) REFERENCES assets (id)
    )
    """,
    """
    CREATE TABLE connections (
        id VARCHAR NOT NULL,
        org_id VARCHAR NOT NULL,
        from_asset_id VARCHAR NOT NULL,
        to_asset_id VARCHAR NOT NULL,
        relation VARCHAR(20),
        port INTEGER,
        weight FLOAT NOT NULL,
        note VARCHAR(255),
        PRIMARY KEY (id),
        FOREIGN KEY(org_id) REFERENCES organizations (id),
        FOREIGN KEY(from_asset_id) REFERENCES assets (id),
        FOREIGN KEY(to_asset_id) REFERENCES assets (id)
    )
    """,
    """
    CREATE TABLE deep_scans (
        id VARCHAR NOT NULL,
        org_id VARCHAR NOT NULL,
        asset_id VARCHAR,
        scan_type VARCHAR(50) NOT NULL,
        target_ip VARCHAR(255) NOT NULL,
        target VARCHAR(255) NOT NULL,
        status VARCHAR(20) NOT NULL,
        available BOOLEAN NOT NULL,
        unavailable_reason VARCHAR(255),
        result_json JSON NOT NULL,
        started_at DATETIME,
        completed_at DATETIME,
        created_at DATETIME NOT NULL,
        PRIMARY KEY (id),
        FOREIGN KEY(org_id) REFERENCES organizations (id),
        FOREIGN KEY(asset_id) REFERENCES assets (id)
    )
    """,
    """
    CREATE TABLE findings (
        id VARCHAR NOT NULL,
        org_id VARCHAR NOT NULL,
        asset_id VARCHAR NOT NULL,
        title VARCHAR(255) NOT NULL,
        cve_id VARCHAR(20),
        cvss FLOAT NOT NULL,
        severity VARCHAR(20) NOT NULL,
        status VARCHAR(20) NOT NULL,
        description TEXT NOT NULL,
        mitre_technique VARCHAR(50),
        mitre_tactic VARCHAR(100),
        created_at DATETIME NOT NULL,
        PRIMARY KEY (id),
        FOREIGN KEY(org_id) REFERENCES organizations (id),
        FOREIGN KEY(asset_id) REFERENCES assets (id)
    )
    """,
    """
    CREATE TABLE services (
        id VARCHAR NOT NULL,
        org_id VARCHAR NOT NULL,
        asset_id VARCHAR NOT NULL,
        name VARCHAR(100) NOT NULL,
        port INTEGER,
        protocol VARCHAR(10) NOT NULL,
        version VARCHAR(50),
        PRIMARY KEY (id),
        FOREIGN KEY(org_id) REFERENCES organizations (id),
        FOREIGN KEY(asset_id) REFERENCES assets (id)
    )
    """,
    """
    CREATE TABLE asset_vulnerabilities (
        id VARCHAR NOT NULL,
        org_id VARCHAR NOT NULL,
        asset_id VARCHAR NOT NULL,
        vulnerability_id VARCHAR NOT NULL,
        service_id VARCHAR,
        status VARCHAR(20) NOT NULL,
        detected_at DATETIME NOT NULL,
        resolved_at DATETIME,
        PRIMARY KEY (id),
        UNIQUE (asset_id, vulnerability_id),
        CHECK (status IN ('open','remediating','resolved','accepted')),
        FOREIGN KEY(org_id) REFERENCES organizations (id),
        FOREIGN KEY(asset_id) REFERENCES assets (id),
        FOREIGN KEY(vulnerability_id) REFERENCES vulnerabilities (id),
        FOREIGN KEY(service_id) REFERENCES services (id)
    )
    """,
    """
    CREATE TABLE attack_path_steps (
        id VARCHAR NOT NULL,
        path_id VARCHAR NOT NULL,
        step_index INTEGER NOT NULL,
        asset_id VARCHAR,
        via_vulnerability_id VARCHAR,
        edge_weight FLOAT,
        PRIMARY KEY (id),
        FOREIGN KEY(path_id) REFERENCES attack_paths (id)
    )
    """,
    "CREATE UNIQUE INDEX ix_agents_agent_key ON agents (agent_key)",
    "CREATE INDEX ix_agents_org_id ON agents (org_id)",
    "CREATE INDEX ix_asset_vulnerabilities_asset_id ON asset_vulnerabilities (asset_id)",
    "CREATE INDEX ix_asset_vulnerabilities_org_id ON asset_vulnerabilities (org_id)",
    "CREATE INDEX ix_asset_vulnerabilities_vulnerability_id ON asset_vulnerabilities (vulnerability_id)",
    "CREATE INDEX ix_findings_org_status ON asset_vulnerabilities (org_id, status)",
    "CREATE INDEX ix_assets_ip ON assets (ip)",
    "CREATE INDEX ix_assets_org_id ON assets (org_id)",
    "CREATE INDEX ix_attack_path_steps_path_id ON attack_path_steps (path_id)",
    "CREATE INDEX ix_attack_paths_org_id ON attack_paths (org_id)",
    "CREATE INDEX ix_attack_paths_target_asset_id ON attack_paths (target_asset_id)",
    "CREATE INDEX ix_auto_scan_configs_org_id ON auto_scan_configs (org_id)",
    "CREATE INDEX ix_connections_from_asset_id ON connections (from_asset_id)",
    "CREATE INDEX ix_connections_org_id ON connections (org_id)",
    "CREATE INDEX ix_connections_to_asset_id ON connections (to_asset_id)",
    "CREATE INDEX ix_deep_scans_org_id ON deep_scans (org_id)",
    "CREATE INDEX ix_endpoint_agents_agent_id ON endpoint_agents (agent_id)",
    "CREATE INDEX ix_endpoint_agents_agent_token_hash ON endpoint_agents (agent_token_hash)",
    "CREATE INDEX ix_endpoint_agents_device_id ON endpoint_agents (device_id)",
    "CREATE INDEX ix_endpoint_agents_org_id ON endpoint_agents (org_id)",
    "CREATE INDEX ix_endpoint_pairing_code_hash ON endpoint_pairing_sessions (pairing_code_hash)",
    "CREATE INDEX ix_endpoint_pairing_sessions_agent_id ON endpoint_pairing_sessions (agent_id)",
    "CREATE INDEX ix_endpoint_pairing_sessions_org_id ON endpoint_pairing_sessions (org_id)",
    "CREATE INDEX ix_findings_asset_id ON findings (asset_id)",
    "CREATE INDEX ix_findings_org_id ON findings (org_id)",
    "CREATE INDEX ix_forecast_jobs_org_id ON forecast_jobs (org_id)",
    "CREATE INDEX ix_legacy_paths_org_id ON legacy_paths (org_id)",
    "CREATE INDEX ix_legacy_paths_target_asset_id ON legacy_paths (target_asset_id)",
    "CREATE INDEX ix_live_devices_ip ON live_devices (ip)",
    "CREATE INDEX ix_live_devices_org_id ON live_devices (org_id)",
    "CREATE INDEX ix_live_observations_org_id ON live_observations (org_id)",
    "CREATE INDEX ix_live_threats_org_id ON live_threats (org_id)",
    "CREATE INDEX ix_live_tracking_sessions_device_id ON live_tracking_sessions (device_id)",
    "CREATE INDEX ix_live_tracking_sessions_org_id ON live_tracking_sessions (org_id)",
    "CREATE INDEX ix_live_tracking_sessions_target_ip ON live_tracking_sessions (target_ip)",
    "CREATE INDEX ix_netconfig_analyses_org_id ON netconfig_analyses (org_id)",
    "CREATE INDEX ix_network_coverage_org_id ON network_coverage (org_id)",
    "CREATE INDEX ix_network_devices_org_id ON network_devices (org_id)",
    "CREATE UNIQUE INDEX ix_organizations_slug ON organizations (slug)",
    "CREATE INDEX ix_remediation_actions_org_id ON remediation_actions (org_id)",
    "CREATE INDEX ix_remediations_asset_vulnerability_id ON remediations (asset_vulnerability_id)",
    "CREATE INDEX ix_remediations_org_id ON remediations (org_id)",
    "CREATE INDEX ix_risk_zones_org_id ON risk_zones (org_id)",
    "CREATE INDEX ix_scans_org_id ON scans (org_id)",
    "CREATE INDEX ix_services_asset_id ON services (asset_id)",
    "CREATE INDEX ix_services_org_id ON services (org_id)",
    "CREATE INDEX ix_threat_intel_org_id ON threat_intel (org_id)",
    "CREATE INDEX ix_url_analyses_domain ON url_analyses (domain)",
    "CREATE INDEX ix_url_analyses_org_id ON url_analyses (org_id)",
    "CREATE INDEX ix_users_org_id ON users (org_id)",
)
