"""Restore the whole database from a backup file.

A backup is UNTRUSTED INPUT: anyone can hand you a file called "backup.sqlite3". So it is checked before
anything is replaced, and the check never executes anything from the file:

  * opened read-only and immutable, with trusted_schema off;
  * only this app's own tables and indexes are allowed - no triggers, views, virtual tables or other objects;
  * SQLite's own integrity and foreign-key checks must pass;
  * every investigation's evidence hash chain must verify (a damaged or edited backup is refused);
  * stored JSON must parse; a schema version newer than this app is refused.

Applying it: the current database is first copied to `pre_restore_<time>.sqlite3` in the data folder, then the
backup is copied over the live database in ONE SQLite transaction (all or nothing). Afterwards tasks that were
approved or running are reset to 'proposed': a restored file must never start network activity by itself.
"""
from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path

from . import db

MAGIC = b"SQLite format 3\x00"

# columns every investigation database has had since v0.1 (later columns are added by db.init_db migrations)
REQUIRED = {
    "investigations": {"id", "title", "target", "target_type", "purpose", "authorised", "created_at", "status"},
    "evidence": {"id", "investigation_id", "connector", "subject", "observed_at", "source_url", "status", "data_json", "sha256"},
    "connector_runs": {"id", "investigation_id", "connector", "status", "started_at", "finished_at", "message"},
    "analyses": {"id", "investigation_id", "created_at", "model", "evidence_head", "prompt_sha256", "output_json"},
    "tasks": {"id", "investigation_id", "connector", "subject", "status", "in_scope", "depth", "reason", "created_at", "updated_at"},
    "audit_log": {"id", "ts", "investigation_id", "action", "detail"},
}
ALLOWED_TABLES = set(REQUIRED) | {"entities", "sqlite_sequence"}   # entities arrived in schema 3; older backups lack it
ALLOWED_INDEXES = {"idx_evidence_inv", "idx_runs_inv"}


class RestoreError(ValueError):
    """The file cannot be restored; the message is safe to show to the user."""


def _readonly(path: Path) -> sqlite3.Connection:
    con = sqlite3.connect(f"{path.as_uri()}?mode=ro&immutable=1", uri=True)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA trusted_schema=OFF")
    return con


def validate(path: Path) -> dict:
    """Raise RestoreError, or return a summary of what the backup contains."""
    try:
        with open(path, "rb") as fh:
            head = fh.read(16)
    except OSError as exc:
        raise RestoreError(f"Could not read the file: {exc.strerror or exc}") from None
    if head != MAGIC:
        raise RestoreError("This is not a SQLite database file.")
    try:
        con = _readonly(path)
    except sqlite3.Error as exc:
        raise RestoreError(f"The file could not be opened as a database: {exc}") from None
    try:
        try:
            return _validate_open(con)
        except sqlite3.Error as exc:
            raise RestoreError(f"The database is damaged or unreadable: {exc}") from None
    finally:
        con.close()


def _validate_open(con: sqlite3.Connection) -> dict:
    version = con.execute("PRAGMA user_version").fetchone()[0]
    if version > db.SCHEMA_VERSION:
        raise RestoreError(f"This backup is from a newer version of the app (schema {version}; this app supports up to "
                           f"{db.SCHEMA_VERSION}). Update the app first.")
    objects = con.execute("SELECT type, name, tbl_name FROM sqlite_master").fetchall()
    for o in objects:
        t, name = o["type"], o["name"]
        if t == "table" and name in ALLOWED_TABLES:
            continue
        if t == "index" and (name in ALLOWED_INDEXES or name.startswith("sqlite_autoindex_")):
            continue
        raise RestoreError(f"Refused: the file contains an unexpected database object ({t} '{name}'). "
                           "Only backups made by this app are accepted.")
    present = {o["name"] for o in objects if o["type"] == "table"}
    missing = sorted(set(REQUIRED) - present)
    if missing:
        raise RestoreError("This does not look like an AI-OSINT backup (missing table(s): " + ", ".join(missing) + ").")
    for table, cols in REQUIRED.items():
        have = {r["name"] for r in con.execute(f"PRAGMA table_info({table})")}
        if not cols <= have:
            raise RestoreError(f"This does not look like an AI-OSINT backup (table '{table}' lacks column(s): "
                               + ", ".join(sorted(cols - have)) + ").")
    result = con.execute("PRAGMA integrity_check").fetchall()
    if [r[0] for r in result] != ["ok"]:
        raise RestoreError("The database failed SQLite's integrity check: " + "; ".join(str(r[0]) for r in result[:3]))
    if con.execute("PRAGMA foreign_key_check").fetchone():
        raise RestoreError("The database has records that point at investigations that do not exist.")

    investigations = [dict(r) for r in con.execute("SELECT id, title, target FROM investigations ORDER BY id")]
    evidence_total = legacy_total = 0
    problems: list[dict] = []
    for inv in investigations:
        rows = [dict(r) for r in con.execute(
            "SELECT * FROM evidence WHERE investigation_id=? ORDER BY id", (inv["id"],))]
        for r in rows:
            r.setdefault("chain_sha256", None)   # v0.1 databases have no chain column
            try:
                json.loads(r["data_json"])
            except (TypeError, ValueError):
                raise RestoreError(f"Evidence record {r['id']} holds data that is not valid JSON.") from None
        probs, legacy = db.check_rows(rows)
        problems += [{"investigation_id": inv["id"], **p} for p in probs]
        evidence_total += len(rows)
        legacy_total += legacy
    for (blob,) in con.execute("SELECT output_json FROM analyses"):
        try:
            json.loads(blob)
        except (TypeError, ValueError):
            raise RestoreError("An AI analysis in the backup holds data that is not valid JSON.") from None
    if problems:
        first = problems[0]
        raise RestoreError(
            f"Refused: the evidence in this backup fails its integrity check ({len(problems)} problem(s); first: "
            f"investigation {first['investigation_id']}, evidence {first['evidence_id']}: {first['problem']}). "
            "The file was edited or damaged after it was made.")
    n_tasks = con.execute("SELECT COUNT(*) FROM tasks WHERE status IN ('approved','running')").fetchone()[0]
    return {"schema_version": version, "investigations": investigations, "evidence": evidence_total,
            "legacy_unchained": legacy_total, "tasks_to_reapprove": n_tasks,
            "analyses": con.execute("SELECT COUNT(*) FROM analyses").fetchone()[0],
            "audit_entries": con.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]}


def current_summary() -> dict:
    with db.conn() as con:
        return {"investigations": con.execute("SELECT COUNT(*) FROM investigations").fetchone()[0],
                "evidence": con.execute("SELECT COUNT(*) FROM evidence").fetchone()[0]}


def apply(path: Path) -> dict:
    """Validate, keep a safety copy of the current database, then replace it atomically."""
    summary = validate(path)
    safety = db.data_dir() / ("pre_restore_" + re.sub(r"\D", "", db.now()[:26]) + ".sqlite3")
    before = current_summary()
    src = sqlite3.connect(db.db_path())
    dst = sqlite3.connect(safety)
    try:
        src.backup(dst)
    finally:
        dst.close()
        src.close()
    cand = _readonly(path)
    live = sqlite3.connect(db.db_path(), timeout=30)
    try:
        cand.backup(live)          # one transaction: either the whole backup is applied or nothing changes
    except sqlite3.Error as exc:
        raise RestoreError(f"The restore failed and the current database was left unchanged: {exc}") from None
    finally:
        live.close()
        cand.close()
    db.init_db()                    # re-enable WAL, migrate older backups, mark interrupted runs
    with db.conn(write=True) as con:
        reset = con.execute("UPDATE tasks SET status='proposed', updated_at=? WHERE status IN ('approved','running')",
                            (db.now(),)).rowcount
    db.audit(None, "database_restored",
             f"restored {len(summary['investigations'])} investigation(s), {summary['evidence']} evidence record(s); "
             f"{reset} approved/running task(s) reset to proposed; previous database kept as {safety.name} "
             f"({before['investigations']} investigation(s), {before['evidence']} evidence record(s))")
    return {"restored": True, **summary, "tasks_reset": reset, "safety_copy": safety.name, "previous": before}
