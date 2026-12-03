import hashlib
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from .config import BIG_MODEL, DB_PATH, KB_FILE, MODEL
from .schemas import Report

APP_DIR = Path(__file__).resolve().parent

# Everything that can change a verdict. If one of these files changes, every cached result becomes
# invalid automatically: the cache key contains a fingerprint of them.
VERSIONED_FILES = ("config.py", "extractors.py", "url_tools.py", "email_tools.py", "guardrails.py",
                   "image_tools.py", "prompts.py", "llm.py", "rag.py", "graph.py", "risk.py", "schemas.py", "checks.py")


def pipeline_version() -> str:
    h = hashlib.sha256()
    for name in VERSIONED_FILES:
        path = APP_DIR / name
        if path.exists():
            h.update(path.read_bytes())
    if Path(KB_FILE).exists():
        h.update(Path(KB_FILE).read_bytes())           # the explanation notes are part of a report
    h.update(f"{MODEL}|{BIG_MODEL}".encode())          # so are the model names
    return h.hexdigest()[:12]


PIPELINE_VERSION = pipeline_version()                  # computed once, when the server starts


def cache_key(filename: str, data: bytes, text: str) -> str:
    # Same content + same kind of input + same pipeline = same answer.
    content = data if data else text.encode()
    ext = Path(filename).suffix.lower() if filename else ""
    return f"{hashlib.sha256(content).hexdigest()}:{ext}:{PIPELINE_VERSION}"


@contextmanager
def db():
    # A new connection for every operation: simple, and safe when FastAPI runs requests in threads.
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        with conn:                                     # commit on success, roll back on error
            yield conn
    finally:
        conn.close()


def init_db():
    with db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                cache_key   TEXT UNIQUE NOT NULL,
                created_at  TEXT NOT NULL,
                filename    TEXT,
                kind        TEXT,
                label       TEXT,
                risk_score  INTEGER,
                model       TEXT,
                hits        INTEGER NOT NULL DEFAULT 0,
                report_json TEXT NOT NULL
            )""")


def save_scan(key: str, report: Report) -> int:
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with db() as conn:
        cur = conn.execute(
            "INSERT OR REPLACE INTO scans "
            "(cache_key, created_at, filename, kind, label, risk_score, model, hits, report_json) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)",
            (key, now, report.filename, report.kind, report.verdict.label,
             report.verdict.risk_score, report.model, report.model_dump_json()),
        )
        return cur.lastrowid


def get_cached(key: str) -> Report | None:
    with db() as conn:
        row = conn.execute("SELECT id, report_json FROM scans WHERE cache_key = ?", (key,)).fetchone()
        if row is None:
            return None
        conn.execute("UPDATE scans SET hits = hits + 1 WHERE id = ?", (row["id"],))
    return Report.model_validate_json(row["report_json"]).model_copy(update={"cached": True})


def list_scans(limit: int = 50) -> list[dict]:
    with db() as conn:
        rows = conn.execute(
            "SELECT id, created_at, filename, kind, label, risk_score, model, hits "
            "FROM scans ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [dict(r) for r in rows]


def get_scan(scan_id: int) -> Report | None:
    with db() as conn:
        row = conn.execute("SELECT report_json FROM scans WHERE id = ?", (scan_id,)).fetchone()
    return Report.model_validate_json(row["report_json"]) if row else None


def stats() -> dict:
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    with db() as conn:
        row = conn.execute(
            "SELECT COALESCE(SUM(created_at LIKE ? || '%'), 0) AS today, "
            "       COALESCE(SUM(label IN ('phishing', 'suspicious')), 0) AS threats, "
            "       COALESCE(SUM(label = 'safe'), 0) AS cleared "
            "FROM scans", (today,)).fetchone()
    return dict(row)