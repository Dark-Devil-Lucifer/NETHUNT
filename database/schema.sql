PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;

CREATE TABLE IF NOT EXISTS vulnerabilities (
    cve_id TEXT PRIMARY KEY,
    description TEXT,
    published_at TEXT,
    modified_at TEXT,
    vulnerability_status TEXT,
    source TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cvss_metrics (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cve_id TEXT NOT NULL,
    cvss_version TEXT NOT NULL,
    score REAL CHECK(score BETWEEN 0 AND 10),
    severity TEXT,
    vector TEXT,
    source TEXT,
    metric_type TEXT,
    FOREIGN KEY(cve_id)
        REFERENCES vulnerabilities(cve_id)
        ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS vulnerability_references (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cve_id TEXT NOT NULL,
    url TEXT NOT NULL,
    tags TEXT,
    FOREIGN KEY(cve_id)
        REFERENCES vulnerabilities(cve_id)
        ON DELETE CASCADE,
    UNIQUE(cve_id, url)
);

CREATE TABLE IF NOT EXISTS advisory_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cve_id TEXT,
    vendor TEXT NOT NULL,
    product TEXT,
    advisory_url TEXT NOT NULL,
    fixed_version TEXT,
    remediation TEXT,
    FOREIGN KEY(cve_id)
        REFERENCES vulnerabilities(cve_id)
);

CREATE TABLE IF NOT EXISTS feed_metadata (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    feed_name TEXT NOT NULL,
    source_file TEXT,
    sha256 TEXT,
    imported_at TEXT,
    record_count INTEGER DEFAULT 0,
    status TEXT
);

CREATE INDEX IF NOT EXISTS idx_cvss_cve
ON cvss_metrics(cve_id);

CREATE INDEX IF NOT EXISTS idx_references_cve
ON vulnerability_references(cve_id);

CREATE INDEX IF NOT EXISTS idx_advisory_cve
ON advisory_records(cve_id);
