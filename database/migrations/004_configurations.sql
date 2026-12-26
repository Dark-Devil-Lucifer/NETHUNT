PRAGMA foreign_keys = ON;

BEGIN TRANSACTION;

CREATE TABLE IF NOT EXISTS cve_configurations (
    cve_id TEXT PRIMARY KEY,
    configurations_json TEXT NOT NULL
        CHECK(json_valid(configurations_json)),
    configuration_count INTEGER NOT NULL
        CHECK(configuration_count >= 0),
    node_count INTEGER NOT NULL
        CHECK(node_count >= 0),
    cpe_match_count INTEGER NOT NULL
        CHECK(cpe_match_count >= 0),
    source_modified_at TEXT,
    source_file TEXT NOT NULL,
    imported_at TEXT NOT NULL,

    FOREIGN KEY(cve_id)
        REFERENCES vulnerabilities(cve_id)
        ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS configuration_imports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_file TEXT NOT NULL,
    sha256 TEXT NOT NULL UNIQUE,
    imported_at TEXT NOT NULL,
    records_processed INTEGER NOT NULL,
    records_configured INTEGER NOT NULL,
    records_unconfigured INTEGER NOT NULL,
    records_skipped INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_configuration_count
ON cve_configurations(configuration_count);

COMMIT;
