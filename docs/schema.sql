-- Reference/bootstrap schema for a NEW development database.
-- Existing Aiven threat/device tables are already provisioned: do not drop or recreate them.
-- Apply migrations/20261122_01_add_stored_intelligence.sql to an existing A5 database.
-- Then apply migrations/20261129_01_add_decision_support.sql for A6.
-- IF NOT EXISTS preserves existing tables; it does not migrate mismatched schemas.
-- Apply the final migrations or run flask --app app:create_app upgrade-final for existing installations.

CREATE TABLE IF NOT EXISTS profile_devices (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    owner_sub VARCHAR(255) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    name VARCHAR(80) NOT NULL,
    ip_address VARCHAR(45) NOT NULL,
    result_json JSON NULL,
    checked_at DATETIME NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    KEY idx_devices_owner (owner_sub)
);

CREATE TABLE IF NOT EXISTS user_threats (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    owner_sub VARCHAR(255) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    name VARCHAR(120) NOT NULL,
    severity VARCHAR(10) NOT NULL,
    category VARCHAR(80) NOT NULL,
    description TEXT NOT NULL,
    mitigation TEXT NOT NULL,
    source_provider VARCHAR(64) NULL,
    source_url VARCHAR(512) NULL,
    source_external_id VARCHAR(80) NULL,
    source_published_at DATETIME(6) NULL,
    source_updated_at DATETIME(6) NULL,
    source_acquired_at DATETIME(6) NULL,
    source_edited_at DATETIME(6) NULL,
    PRIMARY KEY (id),
    CONSTRAINT uq_threat_owner_source UNIQUE (owner_sub, source_provider, source_external_id),
    KEY idx_threats_owner (owner_sub)
);

CREATE TABLE IF NOT EXISTS stored_intelligence (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    owner_sub VARCHAR(255) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    user_request TEXT NOT NULL,
    generated_output JSON NOT NULL,
    prompt_version VARCHAR(64) NOT NULL,
    model_identifier VARCHAR(160) NOT NULL,
    generated_at_utc DATETIME(6) NOT NULL,
    source_record_ids JSON NOT NULL,
    context_snapshot JSON NOT NULL,
    PRIMARY KEY (id),
    KEY idx_intelligence_owner_generated (owner_sub, generated_at_utc)
);

-- Additive A6 migration; apply AFTER 20261122_01_add_stored_intelligence.sql.
-- Requires InnoDB stored_intelligence with BIGINT UNSIGNED id; MySQL 8.0.16+
-- is required for enforced CHECK constraints. All application writes validate too.
-- No existing table or data is changed. No DDL is run at application startup.
-- MySQL DDL commits implicitly; review the target and back up before applying.
-- IF NOT EXISTS permits reruns after partial application; inspect existing shapes.

CREATE TABLE IF NOT EXISTS decision_sessions (
	id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
	summary_id BIGINT UNSIGNED NOT NULL,
	user_request TEXT NOT NULL,
	strategy_version VARCHAR(64) NOT NULL,
	confidence_version VARCHAR(64) NOT NULL,
	created_at_utc DATETIME(6) NOT NULL,
	assessment_snapshot JSON NOT NULL,
	PRIMARY KEY (id),
	CONSTRAINT uq_decision_generation_policy UNIQUE (summary_id, strategy_version, confidence_version),
	FOREIGN KEY(summary_id) REFERENCES stored_intelligence (id) ON DELETE RESTRICT
)ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS decision_options (
	id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
	session_id BIGINT UNSIGNED NOT NULL,
	source_record_id BIGINT UNSIGNED NOT NULL,
	`role` VARCHAR(16) NOT NULL,
	display_rank INTEGER NOT NULL,
	explanation TEXT NOT NULL,
	ranking_factors JSON NOT NULL,
	evidence_references JSON NOT NULL,
	confidence VARCHAR(6) NOT NULL,
	confidence_reasons JSON NOT NULL,
	displayed_snapshot JSON NOT NULL,
	PRIMARY KEY (id),
	CONSTRAINT uq_option_session_id UNIQUE (session_id, id),
	CONSTRAINT uq_option_rank UNIQUE (session_id, display_rank),
	CONSTRAINT uq_option_source UNIQUE (session_id, source_record_id),
	CONSTRAINT ck_option_role CHECK (role IN ('primary', 'alternative')),
	CONSTRAINT ck_option_rank CHECK (display_rank BETWEEN 1 AND 3),
	CONSTRAINT ck_option_confidence CHECK (confidence IN ('High', 'Medium', 'Low')),
	FOREIGN KEY(session_id) REFERENCES decision_sessions (id) ON DELETE RESTRICT
)ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS user_decisions (
	id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
	session_id BIGINT UNSIGNED NOT NULL,
	selected_option_id BIGINT UNSIGNED,
	action VARCHAR(24) NOT NULL,
	rating INTEGER,
	comment TEXT,
	created_at_utc DATETIME(6) NOT NULL,
	feedback_at_utc DATETIME(6),
	PRIMARY KEY (id),
	CONSTRAINT uq_user_decision_session UNIQUE (session_id),
	CONSTRAINT fk_decision_selected_option FOREIGN KEY(session_id, selected_option_id) REFERENCES decision_options (session_id, id) ON DELETE RESTRICT,
	CONSTRAINT ck_decision_action CHECK (action IN ('accept', 'reject', 'select-alternative')),
	CONSTRAINT ck_decision_selection CHECK ((action = 'reject' AND selected_option_id IS NULL) OR (action IN ('accept', 'select-alternative') AND selected_option_id IS NOT NULL)),
	CONSTRAINT ck_decision_rating CHECK (rating IS NULL OR rating BETWEEN 1 AND 5),
	FOREIGN KEY(session_id) REFERENCES decision_sessions (id) ON DELETE RESTRICT
)ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS decision_telemetry (
	id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
	session_id BIGINT UNSIGNED NOT NULL,
	option_id BIGINT UNSIGNED,
	event_key VARCHAR(96) NOT NULL,
	event_type VARCHAR(32) NOT NULL,
	payload JSON NOT NULL,
	created_at_utc DATETIME(6) NOT NULL,
	PRIMARY KEY (id),
	CONSTRAINT uq_decision_event UNIQUE (session_id, event_key),
	CONSTRAINT fk_telemetry_option FOREIGN KEY(session_id, option_id) REFERENCES decision_options (session_id, id) ON DELETE RESTRICT,
	CONSTRAINT ck_decision_event_type CHECK (event_type IN ('recommendation_displayed', 'confidence_displayed', 'alternative_selected', 'decision_submitted', 'feedback_submitted', 'rating_submitted')),
	FOREIGN KEY(session_id) REFERENCES decision_sessions (id) ON DELETE RESTRICT
)ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS search_events (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    owner_sub VARCHAR(255) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    event_type VARCHAR(16) NOT NULL,
    filters_json JSON NOT NULL,
    sort_order VARCHAR(16) NOT NULL,
    page_number INT NOT NULL,
    result_count INT NOT NULL,
    duration_ms INT NOT NULL,
    created_at_utc DATETIME(6) NOT NULL,
    PRIMARY KEY (id),
    KEY idx_search_owner_created (owner_sub, created_at_utc),
    KEY idx_search_created (created_at_utc),
    CONSTRAINT ck_search_event_type CHECK (event_type IN ('submission', 'pagination'))
) ENGINE=InnoDB;
