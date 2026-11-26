"""SQLite persistence layer for assessments, evidence, and reports."""

from __future__ import annotations

import json
import sqlite3
import uuid
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from .config import DB_PATH


# ---------------------------------------------------------------------------
# Schema
# ---------------------------------------------------------------------------

_SCHEMA = """
CREATE TABLE IF NOT EXISTS assessments (
    id              TEXT PRIMARY KEY,
    target_mac      TEXT NOT NULL,
    mode            TEXT NOT NULL DEFAULT 'full',
    status          TEXT NOT NULL DEFAULT 'pending',
    started_at      TEXT NOT NULL,
    finished_at     TEXT,
    device_name     TEXT,
    device_type     TEXT,
    manufacturer    TEXT,
    android_version TEXT,
    patch_level     TEXT,
    build_id        TEXT,
    bt_bredr        INTEGER,
    bt_ble          INTEGER,
    results_json    TEXT,
    error           TEXT
);

CREATE TABLE IF NOT EXISTS cve_results (
    id              TEXT PRIMARY KEY,
    assessment_id   TEXT NOT NULL REFERENCES assessments(id),
    cve_id          TEXT NOT NULL,
    status          TEXT NOT NULL,
    details         TEXT,
    evidence_json   TEXT,
    created_at      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence (
    id              TEXT PRIMARY KEY,
    assessment_id   TEXT NOT NULL REFERENCES assessments(id),
    evidence_type   TEXT NOT NULL,
    source          TEXT,
    content         TEXT,
    timestamp       TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS harness_runs (
    id              TEXT PRIMARY KEY,
    assessment_id   TEXT,
    cve_id          TEXT NOT NULL,
    test_name       TEXT NOT NULL,
    passed          INTEGER NOT NULL,
    output          TEXT,
    asan_output     TEXT,
    ran_at          TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS reports (
    id              TEXT PRIMARY KEY,
    assessment_id   TEXT NOT NULL REFERENCES assessments(id),
    format          TEXT NOT NULL,
    file_path       TEXT NOT NULL,
    created_at      TEXT NOT NULL
);
"""


# ---------------------------------------------------------------------------
# Connection management
# ---------------------------------------------------------------------------

def _init_db(db_path: Path = DB_PATH) -> None:
    with sqlite3.connect(str(db_path)) as conn:
        conn.executescript(_SCHEMA)


@contextmanager
def get_db(db_path: Path = DB_PATH):
    """Yield a sqlite3.Connection with row_factory set."""
    _init_db(db_path)
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Data-access helpers
# ---------------------------------------------------------------------------

def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _uuid() -> str:
    return uuid.uuid4().hex[:12]


def create_assessment(
    target_mac: str,
    mode: str = "full",
    *,
    db_path: Path = DB_PATH,
) -> str:
    aid = _uuid()
    with get_db(db_path) as conn:
        conn.execute(
            "INSERT INTO assessments (id, target_mac, mode, status, started_at) "
            "VALUES (?, ?, ?, 'running', ?)",
            (aid, target_mac, mode, _now()),
        )
    return aid


def update_assessment(aid: str, *, db_path: Path = DB_PATH, **fields: Any) -> None:
    if not fields:
        return
    cols = ", ".join(f"{k}=?" for k in fields)
    vals = list(fields.values()) + [aid]
    with get_db(db_path) as conn:
        conn.execute(f"UPDATE assessments SET {cols} WHERE id=?", vals)


def finish_assessment(aid: str, results: dict, *, db_path: Path = DB_PATH) -> None:
    update_assessment(
        aid,
        status="completed",
        finished_at=_now(),
        results_json=json.dumps(results),
        db_path=db_path,
    )


def fail_assessment(aid: str, error: str, *, db_path: Path = DB_PATH) -> None:
    update_assessment(
        aid, status="failed", finished_at=_now(), error=error, db_path=db_path
    )


def get_assessment(aid: str, *, db_path: Path = DB_PATH) -> Optional[dict]:
    with get_db(db_path) as conn:
        row = conn.execute("SELECT * FROM assessments WHERE id=?", (aid,)).fetchone()
    return dict(row) if row else None


def list_assessments(*, db_path: Path = DB_PATH, limit: int = 50) -> list[dict]:
    with get_db(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM assessments ORDER BY started_at DESC LIMIT ?", (limit,)
        ).fetchall()
    return [dict(r) for r in rows]


def add_cve_result(
    assessment_id: str,
    cve_id: str,
    status: str,
    details: str = "",
    evidence: dict | None = None,
    *,
    db_path: Path = DB_PATH,
) -> str:
    rid = _uuid()
    with get_db(db_path) as conn:
        conn.execute(
            "INSERT INTO cve_results (id, assessment_id, cve_id, status, details, "
            "evidence_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                rid, assessment_id, cve_id, status, details,
                json.dumps(evidence) if evidence else None, _now(),
            ),
        )
    return rid


def get_cve_results(assessment_id: str, *, db_path: Path = DB_PATH) -> list[dict]:
    with get_db(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM cve_results WHERE assessment_id=? ORDER BY cve_id",
            (assessment_id,),
        ).fetchall()
    return [dict(r) for r in rows]


def add_evidence(
    assessment_id: str,
    evidence_type: str,
    content: str,
    source: str = "",
    *,
    db_path: Path = DB_PATH,
) -> str:
    eid = _uuid()
    with get_db(db_path) as conn:
        conn.execute(
            "INSERT INTO evidence (id, assessment_id, evidence_type, source, "
            "content, timestamp) VALUES (?, ?, ?, ?, ?, ?)",
            (eid, assessment_id, evidence_type, source, content, _now()),
        )
    return eid


def get_evidence(assessment_id: str, *, db_path: Path = DB_PATH) -> list[dict]:
    with get_db(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM evidence WHERE assessment_id=? ORDER BY timestamp",
            (assessment_id,),
        ).fetchall()
    return [dict(r) for r in rows]


def add_harness_run(
    cve_id: str,
    test_name: str,
    passed: bool,
    output: str = "",
    asan_output: str = "",
    assessment_id: str | None = None,
    *,
    db_path: Path = DB_PATH,
) -> str:
    rid = _uuid()
    with get_db(db_path) as conn:
        conn.execute(
            "INSERT INTO harness_runs (id, assessment_id, cve_id, test_name, "
            "passed, output, asan_output, ran_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (rid, assessment_id, cve_id, test_name, int(passed), output, asan_output, _now()),
        )
    return rid


def get_harness_runs(
    assessment_id: str | None = None, *, db_path: Path = DB_PATH
) -> list[dict]:
    with get_db(db_path) as conn:
        if assessment_id:
            rows = conn.execute(
                "SELECT * FROM harness_runs WHERE assessment_id=? ORDER BY ran_at",
                (assessment_id,),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM harness_runs ORDER BY ran_at DESC LIMIT 100"
            ).fetchall()
    return [dict(r) for r in rows]


def add_report(
    assessment_id: str,
    fmt: str,
    file_path: str,
    *,
    db_path: Path = DB_PATH,
) -> str:
    rid = _uuid()
    with get_db(db_path) as conn:
        conn.execute(
            "INSERT INTO reports (id, assessment_id, format, file_path, created_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (rid, assessment_id, fmt, file_path, _now()),
        )
    return rid


def list_reports(*, db_path: Path = DB_PATH) -> list[dict]:
    with get_db(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM reports ORDER BY created_at DESC"
        ).fetchall()
    return [dict(r) for r in rows]


def delete_report(report_id: str, *, db_path: Path = DB_PATH) -> None:
    with get_db(db_path) as conn:
        conn.execute("DELETE FROM reports WHERE id=?", (report_id,))


def clear_cve_results(assessment_id: str, *, db_path: Path = DB_PATH) -> None:
    with get_db(db_path) as conn:
        conn.execute("DELETE FROM cve_results WHERE assessment_id=?", (assessment_id,))
