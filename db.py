import sqlite3
from datetime import datetime


SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    target_path TEXT NOT NULL,
    model       TEXT,
    status      TEXT DEFAULT 'running',
    created_at  TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    finished_at TIMESTAMP
);

CREATE TABLE IF NOT EXISTS endpoints (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id       INTEGER REFERENCES scans(id),
    file_path     TEXT,
    line_number   INTEGER,
    http_method   TEXT,
    route_path    TEXT,
    auth_required INTEGER,
    parameters    TEXT
);

CREATE TABLE IF NOT EXISTS risks (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id     INTEGER REFERENCES scans(id),
    endpoint_id INTEGER REFERENCES endpoints(id),
    title       TEXT,
    description TEXT,
    severity    TEXT,
    category    TEXT
);
"""


def connect(db_path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    conn.commit()
    return conn


def create_scan(conn: sqlite3.Connection, target_path: str, model: str) -> int:
    cur = conn.execute(
        "INSERT INTO scans (target_path, model) VALUES (?, ?)",
        (target_path, model),
    )
    conn.commit()
    return cur.lastrowid


def finish_scan(conn: sqlite3.Connection, scan_id: int) -> None:
    conn.execute(
        "UPDATE scans SET status='completed', finished_at=? WHERE id=?",
        (datetime.utcnow().isoformat(), scan_id),
    )
    conn.commit()


def fail_scan(conn: sqlite3.Connection, scan_id: int) -> None:
    conn.execute(
        "UPDATE scans SET status='failed', finished_at=? WHERE id=?",
        (datetime.utcnow().isoformat(), scan_id),
    )
    conn.commit()


def save_endpoint(
    conn: sqlite3.Connection,
    scan_id: int,
    file_path: str,
    http_method: str,
    route_path: str,
    line_number: int | None = None,
    auth_required: bool | None = None,
    parameters: str | None = None,
) -> int:
    auth_val = None if auth_required is None else int(auth_required)
    cur = conn.execute(
        """INSERT INTO endpoints
           (scan_id, file_path, line_number, http_method, route_path, auth_required, parameters)
           VALUES (?, ?, ?, ?, ?, ?, ?)""",
        (scan_id, file_path, line_number, http_method.upper(), route_path, auth_val, parameters),
    )
    conn.commit()
    return cur.lastrowid


def save_risk(
    conn: sqlite3.Connection,
    scan_id: int,
    endpoint_id: int,
    title: str,
    description: str,
    severity: str,
    category: str,
) -> int:
    cur = conn.execute(
        """INSERT INTO risks (scan_id, endpoint_id, title, description, severity, category)
           VALUES (?, ?, ?, ?, ?, ?)""",
        (scan_id, endpoint_id, title, description, severity.upper(), category),
    )
    conn.commit()
    return cur.lastrowid


def get_endpoints(conn: sqlite3.Connection, scan_id: int) -> list[sqlite3.Row]:
    return conn.execute(
        "SELECT * FROM endpoints WHERE scan_id=? ORDER BY file_path, line_number",
        (scan_id,),
    ).fetchall()


def get_risks(conn: sqlite3.Connection, scan_id: int) -> list[sqlite3.Row]:
    return conn.execute(
        """SELECT r.*, e.route_path, e.http_method
           FROM risks r
           LEFT JOIN endpoints e ON e.id = r.endpoint_id
           WHERE r.scan_id=?
           ORDER BY CASE r.severity
               WHEN 'CRITICAL' THEN 1
               WHEN 'HIGH'     THEN 2
               WHEN 'MEDIUM'   THEN 3
               WHEN 'LOW'      THEN 4
               ELSE 5 END""",
        (scan_id,),
    ).fetchall()
