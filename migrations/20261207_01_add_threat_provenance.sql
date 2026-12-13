-- Existing databases only. The upgrade-final command detects an applied migration.
ALTER TABLE user_threats
    ADD COLUMN source_provider VARCHAR(64) NULL,
    ADD COLUMN source_url VARCHAR(512) NULL,
    ADD COLUMN source_external_id VARCHAR(80) NULL,
    ADD COLUMN source_published_at DATETIME(6) NULL,
    ADD COLUMN source_updated_at DATETIME(6) NULL,
    ADD COLUMN source_acquired_at DATETIME(6) NULL,
    ADD COLUMN source_edited_at DATETIME(6) NULL,
    ADD CONSTRAINT uq_threat_owner_source UNIQUE (owner_sub, source_provider, source_external_id);
