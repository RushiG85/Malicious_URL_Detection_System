import sqlite3
from pathlib import Path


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
            scanned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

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


def save_scan(
    url: str,
    risk_score: int,
    safety_score: int,
    status: str,
    reasons: str,
):
    global _save_scan_counter

    connection = get_connection()
    cursor = connection.cursor()
    cursor.execute(
        """
        INSERT INTO scan_history (url, risk_score, safety_score, status, reasons)
        VALUES (?, ?, ?, ?, ?)
        """,
        (url, risk_score, safety_score, status, reasons),
    )
    connection.commit()
    connection.close()

    # Prune the oldest rows every N saves to keep the DB size bounded.
    _save_scan_counter += 1
    if _save_scan_counter % _PRUNE_EVERY_N_SAVES == 0:
        try:
            prune_scan_history()
        except Exception:
            pass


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

def get_scan_history(limit: int = 50):
    connection = get_connection()
    cursor = connection.cursor()
    cursor.execute(
        """
        SELECT id, url, risk_score, safety_score, status, reasons, scanned_at
        FROM scan_history
        ORDER BY id DESC
        LIMIT ?
        """,
        (limit,),
    )
    rows = cursor.fetchall()
    connection.close()
    return [dict(row) for row in rows]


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
            SUM(CASE WHEN status = 'MALICIOUS' THEN 1 ELSE 0 END) AS malicious_scans
        FROM scan_history
    """)
    row = cursor.fetchone()
    connection.close()
    return {
        "total_scans": row["total_scans"] or 0,
        "safe_scans": row["safe_scans"] or 0,
        "suspicious_scans": row["suspicious_scans"] or 0,
        "malicious_scans": row["malicious_scans"] or 0,
    }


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
