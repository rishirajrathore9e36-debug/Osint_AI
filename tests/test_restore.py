import sqlite3
import threading

import pytest
from fastapi.testclient import TestClient

from app import connectors, db, main, restore
from app.main import app
from tests.test_app import fake_connectors, make


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("AI_OSINT_DATA_DIR", str(tmp_path))
    monkeypatch.setattr(connectors, "RETRY_DELAY", 0)
    db.init_db()
    fake_connectors(monkeypatch)
    monkeypatch.setitem(connectors.CONNECTORS, "archive", lambda d: ({"captures": 0, "hosts": []}, "https://src/a", "completed"))
    return TestClient(app)


def post(client, body, confirm=False):
    return client.post("/api/restore" + ("?confirm=replace" if confirm else ""), content=body,
                       headers={"content-type": "application/octet-stream"})


def backup_bytes(client):
    return client.get("/api/backup").content


def edit(path, sql, *args):
    con = sqlite3.connect(path)
    con.execute(sql, args)
    con.commit()
    con.close()


def count(table):
    with db.conn() as c:
        return c.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]


def test_roundtrip_restores_deleted_investigation(client):
    inv = make(client)
    client.post(f"/api/investigations/{inv}/run")
    data = backup_bytes(client)
    client.delete(f"/api/investigations/{inv}")
    assert count("investigations") == 0
    r = post(client, data, confirm=True)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["restored"] and len(body["investigations"]) == 1 and body["evidence"] >= 1
    assert count("investigations") == 1 and count("evidence") >= 1
    assert client.get(f"/api/investigations/{inv}/verify").json()["ok"] is True


def test_dry_run_changes_nothing_and_describes_both_sides(client):
    inv = make(client)
    data = backup_bytes(client)
    client.delete(f"/api/investigations/{inv}")
    make(client, "other.org")
    r = post(client, data)          # no confirm
    assert r.status_code == 200
    j = r.json()
    assert j["dry_run"] and not j["restored"]
    assert j["investigations"][0]["target"] == "example.com" and j["current"]["investigations"] == 1
    with db.conn() as c:
        assert c.execute("SELECT target FROM investigations").fetchone()[0] == "other.org"   # untouched


def test_current_database_is_kept_as_a_safety_copy(client, tmp_path):
    inv = make(client)
    data = backup_bytes(client)
    client.delete(f"/api/investigations/{inv}")
    make(client, "keepme.org")
    r = post(client, data, confirm=True).json()
    safety = tmp_path / r["safety_copy"]
    assert safety.exists()
    c = sqlite3.connect(safety)
    assert c.execute("SELECT target FROM investigations").fetchone()[0] == "keepme.org"
    c.close()
    assert r["previous"]["investigations"] == 1
    with db.conn() as c2:
        row = c2.execute("SELECT detail FROM audit_log WHERE action='database_restored'").fetchone()
    assert row and r["safety_copy"] in row["detail"]


def test_text_file_gets_a_clear_message(client):
    r = post(client, b"hello world, definitely not a database", confirm=True)
    assert r.status_code == 422 and "not a SQLite database" in r.json()["detail"]


@pytest.mark.parametrize("junk", [b"", b"hello world, definitely not a database", b"SQLite format 3\x00" + b"\x00" * 50])
def test_non_databases_are_refused(client, junk):
    make(client)
    r = post(client, junk, confirm=True)
    assert r.status_code in (400, 422)
    assert count("investigations") == 1


def test_truncated_backup_is_refused(client):
    make(client)
    data = backup_bytes(client)
    r = post(client, data[: len(data) // 2], confirm=True)
    assert r.status_code == 422 and count("investigations") == 1


def test_tampered_evidence_is_refused(client, tmp_path):
    inv = make(client)
    client.post(f"/api/investigations/{inv}/run")
    f = tmp_path / "t.sqlite3"
    f.write_bytes(backup_bytes(client))
    edit(f, "UPDATE evidence SET data_json=? WHERE id=1", '{"exists": false}')
    r = post(client, f.read_bytes(), confirm=True)
    assert r.status_code == 422 and "integrity" in r.json()["detail"]
    assert count("evidence") >= 1


def test_deleted_evidence_row_breaks_chain_and_is_refused(client, tmp_path):
    inv = make(client)
    client.post(f"/api/investigations/{inv}/run")
    f = tmp_path / "t.sqlite3"
    f.write_bytes(backup_bytes(client))
    edit(f, "DELETE FROM evidence WHERE id=2")
    assert post(client, f.read_bytes(), confirm=True).status_code == 422


@pytest.mark.parametrize("sql", [
    "CREATE TRIGGER evil AFTER INSERT ON audit_log BEGIN DELETE FROM evidence; END",
    "CREATE VIEW v AS SELECT * FROM evidence",
    "CREATE TABLE extra (x)",
    "CREATE INDEX sneaky ON audit_log(action)",
])
def test_unexpected_database_objects_are_refused(client, tmp_path, sql):
    make(client)
    f = tmp_path / "t.sqlite3"
    f.write_bytes(backup_bytes(client))
    edit(f, sql)
    r = post(client, f.read_bytes(), confirm=True)
    assert r.status_code == 422 and "unexpected database object" in r.json()["detail"]
    assert count("investigations") == 1


def test_foreign_database_is_refused(client, tmp_path):
    f = tmp_path / "other.sqlite3"
    c = sqlite3.connect(f)
    c.execute("CREATE TABLE users (id, name)")
    c.commit(); c.close()
    r = post(client, f.read_bytes(), confirm=True)
    assert r.status_code == 422


def test_missing_required_column_is_refused(client, tmp_path):
    make(client)
    f = tmp_path / "t.sqlite3"
    f.write_bytes(backup_bytes(client))
    edit(f, "ALTER TABLE investigations DROP COLUMN purpose")
    r = post(client, f.read_bytes(), confirm=True)
    assert r.status_code == 422 and "lacks column" in r.json()["detail"]


def test_newer_schema_is_refused(client, tmp_path):
    make(client)
    f = tmp_path / "t.sqlite3"
    f.write_bytes(backup_bytes(client))
    edit(f, f"PRAGMA user_version={db.SCHEMA_VERSION + 1}")
    r = post(client, f.read_bytes(), confirm=True)
    assert r.status_code == 422 and "newer version" in r.json()["detail"]


def _rewrite_last_evidence(path, new_body):
    """Replace the newest evidence payload and recompute its hash AND chain link, so integrity checks pass."""
    c = sqlite3.connect(path)
    c.row_factory = sqlite3.Row
    rows = [dict(r) for r in c.execute("SELECT * FROM evidence ORDER BY id")]
    last, prev = rows[-1], (rows[-2]["chain_sha256"] if len(rows) > 1 else "")
    last["data_json"], last["sha256"] = new_body, db.sha256_text(new_body)
    c.execute("UPDATE evidence SET data_json=?, sha256=?, chain_sha256=? WHERE id=?",
              (new_body, last["sha256"], db.chain_hash(prev or "", last), last["id"]))
    c.commit()
    c.close()


def test_invalid_json_payload_is_refused(client, tmp_path):
    inv = make(client)
    client.post(f"/api/investigations/{inv}/run")
    f = tmp_path / "t.sqlite3"
    f.write_bytes(backup_bytes(client))
    _rewrite_last_evidence(f, "{not json")
    # sanity: the same rewrite with VALID json is accepted, so the refusal below is about the JSON itself
    g = tmp_path / "g.sqlite3"
    g.write_bytes(backup_bytes(client))
    _rewrite_last_evidence(g, '{"exists": true}')
    assert post(client, g.read_bytes()).status_code == 200
    r = post(client, f.read_bytes(), confirm=True)
    assert r.status_code == 422 and "not valid JSON" in r.json()["detail"]


def test_invalid_analysis_json_is_refused(client, tmp_path):
    inv = make(client)
    f = tmp_path / "t.sqlite3"
    f.write_bytes(backup_bytes(client))
    edit(f, "INSERT INTO analyses (investigation_id, created_at, model, evidence_head, prompt_sha256, output_json) VALUES (?,?,?,?,?,?)",
         inv, "2026-01-01", "m", None, "x", "{broken")
    r = post(client, f.read_bytes(), confirm=True)
    assert r.status_code == 422 and "analysis" in r.json()["detail"]


def test_orphaned_records_are_refused(client, tmp_path):
    make(client)
    f = tmp_path / "t.sqlite3"
    f.write_bytes(backup_bytes(client))
    c = sqlite3.connect(f)               # foreign keys are off by default on a raw connection
    body = db.serialize({"x": 1})
    c.execute("INSERT INTO evidence (investigation_id, connector, subject, observed_at, status, data_json, sha256) VALUES (999,'dns','a.org','t','completed',?,?)",
              (body, db.sha256_text(body)))
    c.commit(); c.close()
    r = post(client, f.read_bytes(), confirm=True)
    assert r.status_code == 422 and "do not exist" in r.json()["detail"]


def test_approved_tasks_are_reset_so_a_restore_never_starts_network_activity(client, tmp_path):
    inv = make(client)
    client.post(f"/api/investigations/{inv}/run")
    client.post(f"/api/investigations/{inv}/plan")
    client.post(f"/api/investigations/{inv}/tasks/approve-in-scope")
    with db.conn() as c:
        approved = c.execute("SELECT COUNT(*) FROM tasks WHERE status='approved'").fetchone()[0]
    assert approved >= 1
    f = tmp_path / "t.sqlite3"
    f.write_bytes(backup_bytes(client))
    edit(f, "UPDATE tasks SET status='running' WHERE id=(SELECT MIN(id) FROM tasks WHERE status='approved')")
    r = post(client, f.read_bytes(), confirm=True)
    assert r.status_code == 200 and r.json()["tasks_reset"] >= approved
    with db.conn() as c:
        assert c.execute("SELECT COUNT(*) FROM tasks WHERE status IN ('approved','running')").fetchone()[0] == 0


def test_running_investigations_are_marked_interrupted_after_restore(client, tmp_path):
    inv = make(client)
    f = tmp_path / "t.sqlite3"
    f.write_bytes(backup_bytes(client))
    edit(f, "UPDATE investigations SET status='running'")
    post(client, f.read_bytes(), confirm=True)
    assert client.get(f"/api/investigations/{inv}").json()["status"] == "interrupted"


def test_restore_blocked_while_a_run_is_in_progress(client):
    inv = make(client)
    data = backup_bytes(client)
    with main._running_lock:
        main._running.add(inv)
    try:
        r = post(client, data, confirm=True)
    finally:
        with main._running_lock:
            main._running.discard(inv)
    assert r.status_code == 409


def test_oversize_upload_is_refused(client, monkeypatch):
    monkeypatch.setattr(main, "MAX_RESTORE_BYTES", 1000)
    r = post(client, b"x" * 5000)
    assert r.status_code == 413


def test_oversize_chunked_upload_without_content_length_is_refused(client, monkeypatch):
    monkeypatch.setattr(main, "MAX_RESTORE_BYTES", 1000)
    make(client)
    def chunks():
        for _ in range(20):
            yield b"x" * 500
    r = client.post("/api/restore?confirm=replace", content=chunks())
    assert r.status_code == 413 and count("investigations") == 1


def test_upload_temp_file_is_cleaned_up(client, tmp_path):
    make(client)
    post(client, b"junk", confirm=True)
    post(client, backup_bytes(client))
    assert not list(tmp_path.glob("upload_*"))


def test_cross_origin_restore_is_refused(client):
    r = client.post("/api/restore?confirm=replace", content=b"x", headers={"origin": "https://evil.example"})
    assert r.status_code == 403


def test_v1_backup_without_chain_columns_restores_and_migrates(client, tmp_path):
    f = tmp_path / "v1.sqlite3"
    c = sqlite3.connect(f)
    c.executescript("""
    CREATE TABLE investigations (id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, target TEXT NOT NULL, target_type TEXT NOT NULL,
        purpose TEXT NOT NULL, authorised INTEGER NOT NULL, created_at TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'created');
    CREATE TABLE evidence (id INTEGER PRIMARY KEY AUTOINCREMENT, investigation_id INTEGER NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
        connector TEXT NOT NULL, subject TEXT NOT NULL, observed_at TEXT NOT NULL, source_url TEXT, status TEXT NOT NULL, data_json TEXT NOT NULL, sha256 TEXT NOT NULL);
    CREATE TABLE connector_runs (id INTEGER PRIMARY KEY AUTOINCREMENT, investigation_id INTEGER NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
        connector TEXT NOT NULL, status TEXT NOT NULL, started_at TEXT NOT NULL, finished_at TEXT NOT NULL, message TEXT);
    CREATE TABLE analyses (id INTEGER PRIMARY KEY AUTOINCREMENT, investigation_id INTEGER NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
        created_at TEXT NOT NULL, model TEXT NOT NULL, evidence_head TEXT, prompt_sha256 TEXT NOT NULL, output_json TEXT NOT NULL);
    CREATE TABLE tasks (id INTEGER PRIMARY KEY AUTOINCREMENT, investigation_id INTEGER NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
        connector TEXT NOT NULL, subject TEXT NOT NULL, status TEXT NOT NULL, in_scope INTEGER NOT NULL, depth INTEGER NOT NULL, reason TEXT NOT NULL,
        created_at TEXT NOT NULL, updated_at TEXT NOT NULL, result_evidence_id INTEGER, message TEXT, UNIQUE (investigation_id, connector, subject));
    CREATE TABLE audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, investigation_id INTEGER, action TEXT NOT NULL, detail TEXT);
    INSERT INTO investigations VALUES (1,'Old','old-site.org','domain','legacy test',1,'2025-01-01','completed');
    """)
    body = db.serialize({"exists": True})
    c.execute("INSERT INTO evidence VALUES (1,1,'dns','old-site.org','2025-01-01',NULL,'completed',?,?)", (body, db.sha256_text(body)))
    c.commit(); c.close()
    r = post(client, f.read_bytes(), confirm=True)
    assert r.status_code == 200, r.text
    assert r.json()["legacy_unchained"] == 1
    v = client.get("/api/investigations/1/verify").json()
    assert v["ok"] and v["legacy_unchained"] == 1
    with db.conn() as c2:
        assert "chain_sha256" in {x["name"] for x in c2.execute("PRAGMA table_info(evidence)")}
        assert c2.execute("PRAGMA journal_mode").fetchone()[0] == "wal"


def test_backup_with_other_page_size_restores(client, tmp_path):
    make(client)
    f = tmp_path / "t.sqlite3"
    f.write_bytes(backup_bytes(client))
    c = sqlite3.connect(f)
    c.execute("PRAGMA page_size=8192")
    c.execute("VACUUM")
    c.close()
    r = post(client, f.read_bytes(), confirm=True)
    assert r.status_code == 200, r.text
    assert count("investigations") == 1


def test_app_still_works_after_restore(client):
    inv = make(client)
    data = backup_bytes(client)
    post(client, data, confirm=True)
    assert client.post(f"/api/investigations/{inv}/run").status_code == 200
    assert make(client, "newdomain.org") > inv
