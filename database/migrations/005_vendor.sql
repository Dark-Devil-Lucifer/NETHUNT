PRAGMA foreign_keys = ON;

BEGIN TRANSACTION;

CREATE TABLE IF NOT EXISTS vendor_package_status (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cve_id TEXT NOT NULL,
    vendor TEXT NOT NULL,
    package_name TEXT NOT NULL,
    release_name TEXT NOT NULL,
    security_status TEXT,
    fixed_version TEXT,
    urgency TEXT,
    advisory_url TEXT NOT NULL,
    source_json TEXT NOT NULL
        CHECK(json_valid(source_json)),
    imported_at TEXT NOT NULL,

    UNIQUE (
        cve_id,
        vendor,
        package_name,
        release_name
    )
);

CREATE TABLE IF NOT EXISTS known_exploited (
    cve_id TEXT PRIMARY KEY,
    vendor TEXT,
    product TEXT,
    vulnerability_name TEXT,
    date_added TEXT,
    due_date TEXT,
    required_action TEXT,
    description TEXT,
    ransomware_use TEXT,
    notes TEXT,
    imported_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS vendor_feed_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    feed_name TEXT NOT NULL,
    source_file TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    source_version TEXT,
    source_timestamp TEXT,
    imported_at TEXT NOT NULL,
    record_count INTEGER NOT NULL
        CHECK(record_count >= 0)
);

CREATE INDEX IF NOT EXISTS idx_vendor_cve
ON vendor_package_status(cve_id);

CREATE INDEX IF NOT EXISTS idx_vendor_package
ON vendor_package_status(package_name);

CREATE INDEX IF NOT EXISTS idx_vendor_release
ON vendor_package_status(release_name);

CREATE INDEX IF NOT EXISTS idx_kev_date
ON known_exploited(date_added);

COMMIT;
