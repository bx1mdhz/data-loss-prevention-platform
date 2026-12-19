"""SQLite storage for the Data Loss Prevention (DLP) Platform.

Defensive, offline tool for your own organisation. It records data assets,
DLP policies, channel controls, incidents and scan results. It never
intercepts real traffic, never blocks a real transfer, and never stores a
full sensitive value found by the scanner (only a redacted form + a hash).
"""
import os
import sqlite3
from datetime import datetime, timezone

DEFAULT_DB = os.environ.get(
    "DLP_DB",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "dlp.db"))

CLASSIFICATIONS = ["public", "internal", "confidential", "restricted"]
CLASS_WEIGHT = {"public": 1, "internal": 2, "confidential": 3, "restricted": 4}
ASSET_TYPES = ["database", "file_share", "saas_app", "endpoint", "server",
               "email_archive", "cloud_storage", "other"]
CHANNELS = ["email", "usb", "cloud_upload", "print", "web_upload", "messaging"]
PATTERN_TYPES = ["email", "card", "iban", "keyword", "phone", "api_key"]
ACTIONS = ["allow", "monitor", "warn", "quarantine", "block"]
ACTION_RANK = {a: i for i, a in enumerate(ACTIONS)}
SEVERITIES = ["low", "medium", "high", "critical"]
SEVERITY_WEIGHT = {"low": 5, "medium": 15, "high": 30, "critical": 50}
INCIDENT_STATUSES = ["new", "triaged", "investigating", "contained",
                     "resolved", "closed", "false_positive"]
OPEN_INCIDENT_STATUSES = ["new", "triaged", "investigating", "contained"]
TASK_STATUSES = ["open", "in_progress", "done", "cancelled"]

SCHEMA = """
CREATE TABLE IF NOT EXISTS assets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    asset_type TEXT NOT NULL DEFAULT 'database',
    classification TEXT NOT NULL DEFAULT 'internal',
    owner TEXT DEFAULT '',
    department TEXT DEFAULT '',
    location TEXT DEFAULT '',
    record_count INTEGER NOT NULL DEFAULT 0,
    encryption_at_rest INTEGER NOT NULL DEFAULT 0,
    last_access_review TEXT DEFAULT '',
    retention_days INTEGER NOT NULL DEFAULT 365,
    status TEXT NOT NULL DEFAULT 'active',
    notes TEXT DEFAULT '',
    created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS policies (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    pattern_type TEXT NOT NULL DEFAULT 'keyword',
    keyword TEXT DEFAULT '',
    classification_min TEXT NOT NULL DEFAULT 'confidential',
    severity TEXT NOT NULL DEFAULT 'medium',
    action TEXT NOT NULL DEFAULT 'monitor',
    threshold INTEGER NOT NULL DEFAULT 1,
    enabled INTEGER NOT NULL DEFAULT 1,
    description TEXT DEFAULT '',
    created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS policy_channels (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    policy_id INTEGER NOT NULL REFERENCES policies(id) ON DELETE CASCADE,
    channel TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(policy_id, channel)
);
CREATE TABLE IF NOT EXISTS channel_controls (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    channel TEXT NOT NULL UNIQUE,
    monitoring_enabled INTEGER NOT NULL DEFAULT 0,
    block_restricted INTEGER NOT NULL DEFAULT 0,
    warn_confidential INTEGER NOT NULL DEFAULT 0,
    owner TEXT DEFAULT '',
    notes TEXT DEFAULT '',
    created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    policy_id INTEGER REFERENCES policies(id) ON DELETE SET NULL,
    asset_id INTEGER REFERENCES assets(id) ON DELETE SET NULL,
    channel TEXT NOT NULL DEFAULT 'email',
    severity TEXT NOT NULL DEFAULT 'medium',
    status TEXT NOT NULL DEFAULT 'new',
    actor TEXT DEFAULT '',
    destination TEXT DEFAULT '',
    match_count INTEGER NOT NULL DEFAULT 0,
    redacted_sample TEXT DEFAULT '',
    detected_at TEXT NOT NULL,
    due_date TEXT DEFAULT '',
    assignee TEXT DEFAULT '',
    resolution TEXT DEFAULT '',
    created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS scan_sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_label TEXT DEFAULT '',
    channel TEXT NOT NULL DEFAULT 'email',
    asset_id INTEGER REFERENCES assets(id) ON DELETE SET NULL,
    classification TEXT NOT NULL DEFAULT 'internal',
    text_length INTEGER NOT NULL DEFAULT 0,
    total_matches INTEGER NOT NULL DEFAULT 0,
    suppressed_matches INTEGER NOT NULL DEFAULT 0,
    risk_score INTEGER NOT NULL DEFAULT 0,
    verdict TEXT NOT NULL DEFAULT 'allow',
    scanned_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS scan_findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER NOT NULL REFERENCES scan_sessions(id) ON DELETE CASCADE,
    policy_id INTEGER REFERENCES policies(id) ON DELETE SET NULL,
    pattern_type TEXT NOT NULL,
    redacted_value TEXT NOT NULL,
    value_hash TEXT NOT NULL,
    match_count INTEGER NOT NULL DEFAULT 1,
    severity TEXT NOT NULL DEFAULT 'medium',
    action TEXT NOT NULL DEFAULT 'monitor',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS exceptions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    label TEXT NOT NULL,
    pattern_type TEXT NOT NULL DEFAULT 'email',
    value_hash TEXT NOT NULL,
    redacted_value TEXT DEFAULT '',
    reason TEXT DEFAULT '',
    approved_by TEXT DEFAULT '',
    expires_at TEXT DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
    UNIQUE(pattern_type, value_hash)
);
CREATE TABLE IF NOT EXISTS tasks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    incident_id INTEGER REFERENCES incidents(id) ON DELETE SET NULL,
    asset_id INTEGER REFERENCES assets(id) ON DELETE SET NULL,
    assignee TEXT DEFAULT '',
    priority TEXT NOT NULL DEFAULT 'medium',
    status TEXT NOT NULL DEFAULT 'open',
    due_date TEXT DEFAULT '',
    notes TEXT DEFAULT '',
    created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    action TEXT NOT NULL,
    entity TEXT NOT NULL,
    entity_id INTEGER,
    detail TEXT DEFAULT '',
    created_at TEXT NOT NULL
);
"""

TABLES = ["scan_findings", "scan_sessions", "tasks", "exceptions", "incidents",
          "policy_channels", "policies", "channel_controls", "assets",
          "audit_log"]


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def today_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def connect(db_path=None):
    conn = sqlite3.connect(db_path or DEFAULT_DB)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db(db_path=None):
    conn = connect(db_path)
    try:
        conn.executescript(SCHEMA)
        _seed_channel_controls(conn)
        conn.commit()
    finally:
        conn.close()
    return db_path or DEFAULT_DB


def _seed_channel_controls(conn):
    ts = now_iso()
    for channel in CHANNELS:
        conn.execute(
            "INSERT OR IGNORE INTO channel_controls "
            "(channel, created_at, updated_at) VALUES (?, ?, ?)",
            (channel, ts, ts))


def audit(conn, action, entity, entity_id=None, detail=""):
    conn.execute(
        "INSERT INTO audit_log (action, entity, entity_id, detail, created_at) "
        "VALUES (?, ?, ?, ?, ?)",
        (action, entity, entity_id, str(detail)[:500], now_iso()))


def clear_all(conn):
    for table in TABLES:
        conn.execute(f"DELETE FROM {table}")
    _seed_channel_controls(conn)


def list_audit(conn, limit=200):
    return [dict(r) for r in conn.execute(
        "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,))]


def counts(conn):
    out = {}
    for table in ["assets", "policies", "incidents", "scan_sessions",
                  "exceptions", "tasks", "channel_controls"]:
        out[table] = conn.execute(
            f"SELECT COUNT(*) FROM {table}").fetchone()[0]
    return out
