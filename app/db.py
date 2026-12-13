"""SQLite storage: connection handling, schema/migrations, tamper-evident evidence chain."""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

BASE = Path(__file__).resolve().parent.parent
SCHEMA_VERSION = 3


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def data_dir() -> Path:
    return Path(os.environ.get("AI_OSINT_DATA_DIR") or BASE / "data")


def db_path() -> Path:
    return data_dir() / "ai_osint.sqlite3"


class DatabaseLocked(RuntimeError):
    """The database is encrypted (locked) or is being locked right now."""


def vault_path() -> Path:
    return data_dir() / "ai_osint.sqlite3.vault"


def is_locked() -> bool:
    """Locked = an encrypted vault exists and the plaintext database does not."""
    return vault_path().exists() and not db_path().exists()


_active = 0
_gate = threading.Condition()
_frozen = False


def freeze(timeout: float = 15.0) -> bool:
    """Refuse new connections and wait for open ones to finish. False (and unfrozen) if they do not."""
    global _frozen
    with _gate:
        _frozen = True
        ok = _gate.wait_for(lambda: _active == 0, timeout)
        if not ok:
            _frozen = False
        return ok


def unfreeze() -> None:
    global _frozen
    with _gate:
        _frozen = False
        _gate.notify_all()


@contextmanager
def conn(write: bool = False) -> Iterator[sqlite3.Connection]:
    """Open a connection that is always closed.

    write=True wraps the block in BEGIN IMMEDIATE ... COMMIT (rolled back on error), so
    read-then-insert sequences such as extending the evidence chain cannot interleave.
    (v0.1 used `with sqlite3.connect()`, which commits but never closes: one leaked
    connection per call.)
    """
    global _active
    with _gate:
        if _frozen or is_locked():
            raise DatabaseLocked("The workbench is locked. Unlock it with your passphrase.")
        _active += 1
    try:
        con = sqlite3.connect(db_path(), timeout=15, isolation_level=None)
    except BaseException:
        with _gate:
            _active -= 1
            _gate.notify_all()
        raise
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys=ON")
    con.execute("PRAGMA busy_timeout=15000")
    try:
        if write:
            con.execute("BEGIN IMMEDIATE")
        yield con
        if write:
            con.execute("COMMIT")
    except BaseException:
        if write and con.in_transaction:
            con.execute("ROLLBACK")
        raise
    finally:
        con.close()
        with _gate:
            _active -= 1
            _gate.notify_all()


def _columns(con: sqlite3.Connection, table: str) -> set[str]:
    return {r["name"] for r in con.execute(f"PRAGMA table_info({table})")}


def init_db() -> None:
    data_dir().mkdir(parents=True, exist_ok=True)
    with conn() as con:
        con.execute("PRAGMA journal_mode=WAL")
        con.executescript("""
        CREATE TABLE IF NOT EXISTS investigations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            target TEXT NOT NULL,
            target_type TEXT NOT NULL,
            purpose TEXT NOT NULL,
            authorised INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'created'
        );
        CREATE TABLE IF NOT EXISTS evidence (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            investigation_id INTEGER NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
            connector TEXT NOT NULL,
            subject TEXT NOT NULL,
            observed_at TEXT NOT NULL,
            source_url TEXT,
            status TEXT NOT NULL,
            data_json TEXT NOT NULL,
            sha256 TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS connector_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            investigation_id INTEGER NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
            connector TEXT NOT NULL,
            status TEXT NOT NULL,
            started_at TEXT NOT NULL,
            finished_at TEXT NOT NULL,
            message TEXT
        );
        CREATE TABLE IF NOT EXISTS analyses (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            investigation_id INTEGER NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
            created_at TEXT NOT NULL,
            model TEXT NOT NULL,
            evidence_head TEXT,
            prompt_sha256 TEXT NOT NULL,
            output_json TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS tasks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            investigation_id INTEGER NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
            connector TEXT NOT NULL,
            subject TEXT NOT NULL,
            status TEXT NOT NULL,              -- proposed | approved | running | done | failed | rejected
            in_scope INTEGER NOT NULL,
            depth INTEGER NOT NULL,
            reason TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            result_evidence_id INTEGER,
            message TEXT,
            origin TEXT NOT NULL DEFAULT 'planner',   -- planner | ai
            UNIQUE (investigation_id, connector, subject)
        );
        CREATE TABLE IF NOT EXISTS entities (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            investigation_id INTEGER NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
            kind TEXT NOT NULL,                -- domain | organisation (never a person)
            value TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'proposed',   -- proposed | confirmed | rejected (a person decides)
            sources_json TEXT NOT NULL,
            created_at TEXT NOT NULL,
            reviewed_at TEXT,
            UNIQUE (investigation_id, kind, value)
        );
        -- No FK on purpose: audit entries outlive a deleted investigation. They hold metadata only, never evidence.
        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT NOT NULL,
            investigation_id INTEGER,
            action TEXT NOT NULL,
            detail TEXT
        );
        """)
        # v1 -> v2 migration (additive, keeps existing data).
        if "run_id" not in _columns(con, "evidence"):
            con.execute("ALTER TABLE evidence ADD COLUMN run_id TEXT")
        if "chain_sha256" not in _columns(con, "evidence"):
            con.execute("ALTER TABLE evidence ADD COLUMN chain_sha256 TEXT")
        if "origin" not in _columns(con, "tasks"):
            con.execute("ALTER TABLE tasks ADD COLUMN origin TEXT NOT NULL DEFAULT 'planner'")
        if "run_id" not in _columns(con, "connector_runs"):
            con.execute("ALTER TABLE connector_runs ADD COLUMN run_id TEXT")
        con.execute("CREATE INDEX IF NOT EXISTS idx_evidence_inv ON evidence(investigation_id)")
        con.execute("CREATE INDEX IF NOT EXISTS idx_runs_inv ON connector_runs(investigation_id)")
        con.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
        # A crash mid-run would otherwise leave an investigation 'running' forever.
        con.execute("UPDATE investigations SET status='interrupted' WHERE status='running'")


def audit(inv_id: int | None, action: str, detail: str = "") -> None:
    """Append-only record of who/what did what. Never raises: auditing must not break the action itself."""
    try:
        with conn(write=True) as con:
            con.execute("INSERT INTO audit_log (ts, investigation_id, action, detail) VALUES (?,?,?,?)",
                        (now(), inv_id, action, detail[:500]))
    except Exception:  # noqa: BLE001
        pass


# ---------------------------------------------------------------- evidence integrity
def serialize(payload: Any) -> str:
    return json.dumps(payload, sort_keys=True, ensure_ascii=False, default=str)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def chain_hash(prev: str, row: dict) -> str:
    """Hash of a row's metadata + payload hash + the previous row's chain hash."""
    material = "\n".join([
        prev or "", row["sha256"], row["connector"], row["subject"],
        row["observed_at"], row.get("source_url") or "", row["status"],
    ])
    return sha256_text(material)


def save_evidence(inv_id: int, connector: str, subject: str, payload: Any, status: str,
                  source_url: str | None = None, run_id: str | None = None,
                  observed_at: str | None = None) -> int:
    body = serialize(payload)
    row = {
        "sha256": sha256_text(body), "connector": connector, "subject": subject,
        "observed_at": observed_at or now(), "source_url": source_url, "status": status,
    }
    with conn(write=True) as con:
        last = con.execute(
            "SELECT chain_sha256 FROM evidence WHERE investigation_id=? ORDER BY id DESC LIMIT 1",
            (inv_id,)).fetchone()
        prev = (last["chain_sha256"] if last else "") or ""
        cur = con.execute(
            """INSERT INTO evidence (investigation_id, connector, subject, observed_at, source_url,
               status, data_json, sha256, run_id, chain_sha256) VALUES (?,?,?,?,?,?,?,?,?,?)""",
            (inv_id, connector, subject, row["observed_at"], source_url, status, body,
             row["sha256"], run_id, chain_hash(prev, row)))
        return int(cur.lastrowid)


def check_rows(rows: list[dict]) -> tuple[list[dict], int]:
    """Recompute payload hashes and the chain over one investigation's evidence rows (in id order).
    Returns (problems, legacy_unchained_count)."""
    problems: list[dict] = []
    prev = ""
    legacy = 0
    for r in rows:
        if sha256_text(r["data_json"]) != r["sha256"]:
            problems.append({"evidence_id": r["id"], "problem": "payload does not match its SHA-256"})
        if r["chain_sha256"] is None:
            legacy += 1          # created by v0.1: payload hash only, no chain
            prev = ""
            continue
        if chain_hash(prev, r) != r["chain_sha256"]:
            problems.append({"evidence_id": r["id"], "problem": "chain link broken (row edited, removed or reordered)"})
        prev = r["chain_sha256"]
    return problems, legacy


def verify_chain(inv_id: int) -> dict:
    """Detects edits, deletions and reordering made outside the app. It is tamper-EVIDENT, not
    tamper-PROOF: someone with write access to the database file could recompute every hash."""
    with conn() as con:
        rows = [dict(r) for r in con.execute(
            "SELECT * FROM evidence WHERE investigation_id=? ORDER BY id", (inv_id,))]
    problems, legacy = check_rows(rows)
    return {"checked": len(rows), "legacy_unchained": legacy, "ok": not problems, "problems": problems,
            "verified_at": now()}
