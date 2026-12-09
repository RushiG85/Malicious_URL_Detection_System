import json
import sqlite3
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit, urlunsplit


# =========================================================
# PATHS
# =========================================================

BASE_DIR = Path(__file__).resolve().parents[3]

DATA_DIR = BASE_DIR / "data"

try:
    DATA_DIR.mkdir(exist_ok=True)
except OSError as _mkdir_err:
    import warnings
    warnings.warn(
        f"Could not create data directory {DATA_DIR}: {_mkdir_err}",
        RuntimeWarning,
        stacklevel=1,
    )

DATABASE_PATH = DATA_DIR / "scan_history.db"


# =========================================================
# DATABASE CONNECTION
# =========================================================

def get_connection():
    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row
    return connection


# =========================================================
# CREATE TABLES
# =========================================================

def create_tables():
    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scan_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT NOT NULL,
            risk_score INTEGER NOT NULL,
            safety_score INTEGER NOT NULL,
            status TEXT NOT NULL,
            reasons TEXT,
            metadata_json TEXT,
            scanned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # Safely migrate older databases that lack metadata_json
    cursor.execute("PRAGMA table_info(scan_history)")
    existing_cols = {row[1] for row in cursor.fetchall()}
    if "metadata_json" not in existing_cols:
        cursor.execute("ALTER TABLE scan_history ADD COLUMN metadata_json TEXT")

    cursor.execute("""
        CREATE INDEX IF NOT EXISTS idx_scan_history_scanned_at
        ON scan_history (scanned_at)
    """)

    cursor.execute("""
        CREATE INDEX IF NOT EXISTS idx_scan_history_status
        ON scan_history (status)
    """)

    cursor.execute("""
        CREATE INDEX IF NOT EXISTS idx_scan_history_url
        ON scan_history (url)
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS user_feedback (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT NOT NULL,
            reported_as TEXT NOT NULL,
            comment TEXT DEFAULT '',
            submitted_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    cursor.execute("""
        CREATE INDEX IF NOT EXISTS idx_user_feedback_submitted_at
        ON user_feedback (submitted_at)
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS user_preferences (
            user_id INTEGER PRIMARY KEY,
            preferences_json TEXT NOT NULL,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
        )
    """)

    connection.commit()
    connection.close()


# =========================================================
# PRUNE OLD SCANS
# =========================================================

_MAX_SCAN_ROWS = 10_000


def prune_scan_history(max_rows: int = _MAX_SCAN_ROWS) -> None:
    """Delete the oldest rows when the table exceeds max_rows.

    Uses a single connection with one atomic transaction to avoid a
    TOCTOU race between the COUNT query and the DELETE statement.
    """
    connection = get_connection()
    cursor = connection.cursor()
    cursor.execute(
        "DELETE FROM scan_history WHERE id IN "
        "(SELECT id FROM scan_history ORDER BY id ASC "
        "LIMIT MAX(0, (SELECT COUNT(*) FROM scan_history) - ?))",
        (max_rows,),
    )
    connection.commit()
    connection.close()


# =========================================================
# SAVE SCAN
# =========================================================

_save_scan_counter: int = 0
_PRUNE_EVERY_N_SAVES: int = 100


def sanitize_url_for_storage(url: str) -> str:
    """Strip query strings and fragments before persisting URLs to scan history."""
    raw = str(url or "").strip()
    if not raw:
        return ""
    try:
        parsed = urlsplit(raw)
        if parsed.scheme in {"http", "https"} and parsed.netloc:
            path = parsed.path or "/"
            return urlunsplit((parsed.scheme, parsed.netloc, path, "", ""))
    except Exception:
        pass
    return raw.split("?", 1)[0].split("#", 1)[0]


def save_scan(
    url: str,
    risk_score: int,
    safety_score: int,
    status: str,
    reasons: str,
    metadata: Optional[Dict[str, Any]] = None,
) -> int:
    global _save_scan_counter

    stored_url = sanitize_url_for_storage(url) or str(url).strip()
    meta_str = json.dumps(metadata, default=str) if metadata else None

    connection = get_connection()
    cursor = connection.cursor()
    cursor.execute(
        """
        INSERT INTO scan_history (url, risk_score, safety_score, status, reasons, metadata_json)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (stored_url, risk_score, safety_score, status, reasons, meta_str),
    )
    scan_id = int(cursor.lastrowid or 0)
    connection.commit()
    connection.close()

    # Prune the oldest rows every N saves to keep the DB size bounded.
    _save_scan_counter += 1
    if _save_scan_counter % _PRUNE_EVERY_N_SAVES == 0:
        try:
            prune_scan_history()
        except Exception:
            pass

    return scan_id


# =========================================================
# SAVE FEEDBACK
# =========================================================

def save_feedback(url: str, reported_as: str, comment: str = "") -> None:
    """Record a user false-positive or false-negative report.

    Stored in the user_feedback table for use in future model retraining.
    reported_as should be one of: 'safe', 'malicious'.
    """
    connection = get_connection()
    cursor = connection.cursor()
    cursor.execute(
        """
        INSERT INTO user_feedback (url, reported_as, comment)
        VALUES (?, ?, ?)
        """,
        (url, reported_as, comment),
    )
    connection.commit()
    connection.close()


# =========================================================
# GET SCAN HISTORY
# =========================================================

def get_scan_history(
    limit: int = 50,
    search: Optional[str] = None,
    status: Optional[str] = None,
) -> List[Dict[str, Any]]:
    connection = get_connection()
    cursor = connection.cursor()

    clauses: List[str] = []
    params: List[Any] = []

    if search and search.strip():
        clauses.append("LOWER(url) LIKE ?")
        params.append(f"%{search.strip().lower()}%")

    if status and status.strip() and status.strip().upper() != "ALL":
        clauses.append("UPPER(status) = ?")
        params.append(status.strip().upper())

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(limit)

    cursor.execute(
        f"""
        SELECT id, url, risk_score, safety_score, status, reasons, metadata_json, scanned_at
        FROM scan_history
        {where_sql}
        ORDER BY id DESC
        LIMIT ?
        """,
        tuple(params),
    )
    rows = cursor.fetchall()
    connection.close()

    results: List[Dict[str, Any]] = []
    for row in rows:
        item = dict(row)
        raw_meta = item.pop("metadata_json", None)
        if raw_meta:
            try:
                item["metadata"] = json.loads(raw_meta)
            except Exception:
                item["metadata"] = None
        else:
            item["metadata"] = None
        results.append(item)
    return results


def get_scan_by_id(scan_id: int) -> Optional[Dict[str, Any]]:
    connection = get_connection()
    cursor = connection.cursor()
    cursor.execute(
        """
        SELECT id, url, risk_score, safety_score, status, reasons, metadata_json, scanned_at
        FROM scan_history
        WHERE id = ?
        """,
        (scan_id,),
    )
    row = cursor.fetchone()
    connection.close()
    if not row:
        return None
    item = dict(row)
    raw_meta = item.pop("metadata_json", None)
    if raw_meta:
        try:
            item["metadata"] = json.loads(raw_meta)
        except Exception:
            item["metadata"] = None
    else:
        item["metadata"] = None
    return item


def delete_scan_by_id(scan_id: int) -> bool:
    connection = get_connection()
    cursor = connection.cursor()
    cursor.execute("DELETE FROM scan_history WHERE id = ?", (scan_id,))
    deleted = cursor.rowcount > 0
    connection.commit()
    connection.close()
    return deleted


# =========================================================
# GET SCAN STATISTICS
# =========================================================

def get_scan_statistics():
    connection = get_connection()
    cursor = connection.cursor()
    cursor.execute("""
        SELECT
            COUNT(*) AS total_scans,
            SUM(CASE WHEN status = 'SAFE' THEN 1 ELSE 0 END) AS safe_scans,
            SUM(CASE WHEN status = 'SUSPICIOUS' THEN 1 ELSE 0 END) AS suspicious_scans,
            SUM(CASE WHEN status = 'MALICIOUS' THEN 1 ELSE 0 END) AS malicious_scans,
            SUM(CASE WHEN status = 'INCONCLUSIVE' THEN 1 ELSE 0 END) AS inconclusive_scans,
            AVG(risk_score) AS avg_risk_score
        FROM scan_history
    """)
    row = cursor.fetchone()

    # Recent 7-day trend
    cursor.execute("""
        SELECT
            DATE(scanned_at) AS scan_date,
            COUNT(*) AS total,
            SUM(CASE WHEN status = 'MALICIOUS' THEN 1 ELSE 0 END) AS malicious,
            SUM(CASE WHEN status = 'SUSPICIOUS' THEN 1 ELSE 0 END) AS suspicious,
            SUM(CASE WHEN status = 'INCONCLUSIVE' THEN 1 ELSE 0 END) AS inconclusive,
            SUM(CASE WHEN status = 'SAFE' THEN 1 ELSE 0 END) AS safe
        FROM scan_history
        WHERE scanned_at IS NOT NULL
        GROUP BY DATE(scanned_at)
        ORDER BY scan_date DESC
        LIMIT 7
    """)
    trend_rows = [dict(r) for r in cursor.fetchall()]
    trend_rows.reverse()

    # Top scanned domains (derived in Python for reliable host extraction)
    cursor.execute(
        "SELECT url, status, risk_score FROM scan_history ORDER BY id DESC LIMIT 500"
    )
    domain_counts: Dict[str, Dict[str, Any]] = {}
    for r in cursor.fetchall():
        try:
            host = (urlsplit(r["url"]).hostname or "").lower()
        except Exception:
            host = ""
        if not host:
            continue
        entry = domain_counts.setdefault(
            host,
            {"domain": host, "count": 0, "flagged_count": 0, "max_risk": 0},
        )
        entry["count"] += 1
        if r["status"] in ("MALICIOUS", "SUSPICIOUS"):
            entry["flagged_count"] += 1
        entry["max_risk"] = max(entry["max_risk"], int(r["risk_score"] or 0))

    top_domains = sorted(
        domain_counts.values(),
        key=lambda d: (d["flagged_count"], d["count"], d["max_risk"]),
        reverse=True,
    )[:6]

    connection.close()
    return {
        "total_scans": row["total_scans"] or 0,
        "safe_scans": row["safe_scans"] or 0,
        "suspicious_scans": row["suspicious_scans"] or 0,
        "malicious_scans": row["malicious_scans"] or 0,
        "inconclusive_scans": row["inconclusive_scans"] or 0,
        "avg_risk_score": round(float(row["avg_risk_score"] or 0.0), 1),
        "daily_trend": trend_rows,
        "top_domains": top_domains,
    }


# =========================================================
# USER ACCOUNTS & PREFERENCES
# =========================================================

_DEFAULT_USER_PREFERENCES: Dict[str, Any] = {
    "language": "en",
    "auto_scan": True,
    "block_malicious": True,
    "link_hover_preview": True,
    "save_history": True,
}


def create_user(name: str, email: str, password_hash: str) -> Dict[str, Any]:
    clean_email = email.strip().lower()
    clean_name = name.strip()
    connection = get_connection()
    cursor = connection.cursor()
    cursor.execute("SELECT id FROM users WHERE email = ?", (clean_email,))
    if cursor.fetchone() is not None:
        connection.close()
        raise ValueError("An account with this email already exists.")

    cursor.execute(
        "INSERT INTO users (name, email, password_hash) VALUES (?, ?, ?)",
        (clean_name, clean_email, password_hash),
    )
    user_id = int(cursor.lastrowid or 0)
    cursor.execute(
        "INSERT OR IGNORE INTO user_preferences (user_id, preferences_json) VALUES (?, ?)",
        (user_id, json.dumps(_DEFAULT_USER_PREFERENCES)),
    )
    connection.commit()
    cursor.execute(
        "SELECT id, name, email, created_at FROM users WHERE id = ?",
        (user_id,),
    )
    user = dict(cursor.fetchone())
    connection.close()
    return user


def get_user_by_email(email: str) -> Optional[Dict[str, Any]]:
    connection = get_connection()
    cursor = connection.cursor()
    cursor.execute(
        "SELECT id, name, email, password_hash, created_at FROM users WHERE email = ?",
        (email.strip().lower(),),
    )
    row = cursor.fetchone()
    connection.close()
    return dict(row) if row else None


def get_user_by_id(user_id: int) -> Optional[Dict[str, Any]]:
    connection = get_connection()
    cursor = connection.cursor()
    cursor.execute(
        "SELECT id, name, email, created_at FROM users WHERE id = ?",
        (user_id,),
    )
    row = cursor.fetchone()
    connection.close()
    return dict(row) if row else None


def get_user_preferences(user_id: int) -> Dict[str, Any]:
    connection = get_connection()
    cursor = connection.cursor()
    cursor.execute(
        "SELECT preferences_json FROM user_preferences WHERE user_id = ?",
        (user_id,),
    )
    row = cursor.fetchone()
    connection.close()
    if not row:
        return dict(_DEFAULT_USER_PREFERENCES)
    try:
        parsed = json.loads(row["preferences_json"])
        return {**_DEFAULT_USER_PREFERENCES, **parsed}
    except Exception:
        return dict(_DEFAULT_USER_PREFERENCES)


def update_user_preferences(user_id: int, updates: Dict[str, Any]) -> Dict[str, Any]:
    current = get_user_preferences(user_id)
    merged = {**current, **{k: v for k, v in updates.items() if k in _DEFAULT_USER_PREFERENCES}}
    connection = get_connection()
    cursor = connection.cursor()
    cursor.execute(
        """
        INSERT INTO user_preferences (user_id, preferences_json, updated_at)
        VALUES (?, ?, CURRENT_TIMESTAMP)
        ON CONFLICT(user_id) DO UPDATE SET
            preferences_json = excluded.preferences_json,
            updated_at = CURRENT_TIMESTAMP
        """,
        (user_id, json.dumps(merged)),
    )
    connection.commit()
    connection.close()
    return merged


# =========================================================
# CLEAR SCAN HISTORY
# =========================================================

def clear_scan_history():
    connection = get_connection()
    cursor = connection.cursor()
    cursor.execute("DELETE FROM scan_history")
    connection.commit()
    connection.close()


# =========================================================
# TEST DATABASE
# =========================================================

if __name__ == "__main__":
    create_tables()
    print("SQLite database created successfully!")
    print("Database location:")
    print(DATABASE_PATH)
