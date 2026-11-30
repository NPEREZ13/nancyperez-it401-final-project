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
