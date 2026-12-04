"""Store this computer's scan summaries in the local SQLite database."""
from contextlib import closing, contextmanager
import os
from pathlib import Path
import sqlite3


DATABASE_PATH = Path(os.environ.get("LOCALAPPDATA") or Path.home() / ".local" / "share") / "PhishGuard" / "scan_history.sqlite3"
LOCAL_HISTORY_ID = "local-desktop"

SCHEMA = """
CREATE TABLE IF NOT EXISTS histories (
    id TEXT PRIMARY KEY
);
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY,
    history_id TEXT NOT NULL REFERENCES histories(id),
    scan_id TEXT NOT NULL,
    timestamp_utc TEXT NOT NULL,
    source TEXT NOT NULL,
    hostname TEXT NOT NULL,
    verdict TEXT NOT NULL,
    risk_score TEXT NOT NULL,
    webpage_inspection TEXT NOT NULL,
    UNIQUE (history_id, scan_id)
);
"""


@contextmanager
def connect_database():
    DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(DATABASE_PATH)) as connection, connection:
        connection.execute("PRAGMA foreign_keys = ON")
        connection.executescript(SCHEMA)
        connection.execute("INSERT OR IGNORE INTO histories (id) VALUES (?)", (LOCAL_HISTORY_ID,))
        yield connection


def save_scan(scan_id: str, timestamp: str, source: str, hostname: str,
              verdict: str, risk_score: str, webpage_inspection: str) -> bool:
    with connect_database() as connection:
        saved = connection.execute(
            """INSERT INTO scans (history_id, scan_id, timestamp_utc, source, hostname, verdict, risk_score, webpage_inspection)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (history_id, scan_id) DO NOTHING""",
            (LOCAL_HISTORY_ID, scan_id, timestamp, source, hostname, verdict, risk_score, webpage_inspection),
        )
        return saved.rowcount == 1


def list_scans() -> list[tuple[str, ...]]:
    with connect_database() as connection:
        return connection.execute(
            """SELECT scan_id, timestamp_utc, source, hostname, verdict, risk_score, webpage_inspection
               FROM scans WHERE history_id = ? ORDER BY id DESC""",
            (LOCAL_HISTORY_ID,),
        ).fetchall()


def delete_scan(scan_id: str) -> bool:
    with connect_database() as connection:
        deleted = connection.execute(
            "DELETE FROM scans WHERE history_id = ? AND scan_id = ?", (LOCAL_HISTORY_ID, scan_id),
        )
        return deleted.rowcount == 1


def clear_history() -> None:
    with connect_database() as connection:
        connection.execute("DELETE FROM scans WHERE history_id = ?", (LOCAL_HISTORY_ID,))
