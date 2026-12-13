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
