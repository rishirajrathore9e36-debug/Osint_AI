import os
import sqlite3

import pytest
from fastapi.testclient import TestClient

from app import db, vault

pytestmark = pytest.mark.skipif(not vault.AVAILABLE, reason="cryptography not installed")
PW = "correct horse battery"


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("AI_OSINT_DATA_DIR", str(tmp_path))
    monkeypatch.setattr(vault, "N_LOG2", 10)          # fast KDF for tests
    monkeypatch.setattr(vault.time, "sleep", lambda _s: None)
    db.unfreeze()
    from app.main import app
    with TestClient(app) as c:
        yield c
    db.unfreeze()


def make_inv(c):
    r = c.post("/api/investigations", json={"title": "Acme check", "target": "example.com",
                                             "purpose": "authorised review", "authorised": True})
    assert r.status_code in (200, 201), r.text
    return r.json()["id"]


def lock(c, pw=PW, confirm=None, **kw):
    return c.post("/api/vault/lock", json={"passphrase": pw, "confirm": pw if confirm is None else confirm, **kw})


def test_roundtrip_and_plaintext_gone(client, tmp_path):
    make_inv(client)
    marker = b"Acme check"
    assert marker in db.db_path().read_bytes()
    assert lock(client).status_code == 200
    assert not db.db_path().exists()
    assert not list(tmp_path.glob("*.sqlite3-wal")) and not list(tmp_path.glob("*.tmp"))
    blob = db.vault_path().read_bytes()
    assert marker not in blob and b"SQLite format" not in blob
    assert client.get("/api/vault/status").json()["locked"] is True
    r = client.post("/api/vault/unlock", json={"passphrase": PW})
    assert r.status_code == 200
    assert db.db_path().exists() and not db.vault_path().exists()
    assert client.get("/api/investigations").json()[0]["title"] == "Acme check"


def test_locked_api_refuses_but_status_works(client):
    make_inv(client)
    lock(client)
    assert client.get("/api/investigations").status_code == 423
    assert client.post("/api/investigations", json={}).status_code == 423
    assert client.get("/api/health").status_code == 200
    assert client.get("/api/vault/status").status_code == 200
    assert client.get("/").status_code == 200
    assert not db.db_path().exists()                  # refusing must not recreate an empty database


def test_wrong_passphrase_keeps_vault(client):
    make_inv(client)
    lock(client)
    r = client.post("/api/vault/unlock", json={"passphrase": "wrong wrong wrong"})
    assert r.status_code == 422 and "Wrong passphrase" in r.json()["detail"]
    assert db.vault_path().exists() and not db.db_path().exists()
    assert client.post("/api/vault/unlock", json={"passphrase": PW}).status_code == 200


def test_passphrase_rules(client):
    make_inv(client)
    assert lock(client, confirm="different one!").status_code == 422
    assert lock(client, pw="short").status_code == 422
    assert db.db_path().exists() and not db.vault_path().exists()


def test_tampering_detected(client):
    make_inv(client)
    lock(client)
    raw = bytearray(db.vault_path().read_bytes())
    raw[len(raw) // 2] ^= 1
    db.vault_path().write_bytes(bytes(raw))
    r = client.post("/api/vault/unlock", json={"passphrase": PW})
    assert r.status_code == 422 and db.vault_path().exists()


def test_truncation_and_chunk_reorder_detected(tmp_path, monkeypatch):
    monkeypatch.setattr(vault, "N_LOG2", 10)
    monkeypatch.setattr(vault, "CHUNK", 4096)
    src = tmp_path / "p"
    src.write_bytes(os.urandom(4096 * 3 + 10))
    enc = tmp_path / "e"
    vault.encrypt_file(src, enc, PW)
    raw = enc.read_bytes()
    hs, cs = vault._HEADER.size, 4096 + 16
    out = tmp_path / "o"
    assert vault.decrypt_file(enc, out, PW) and out.read_bytes() == src.read_bytes()
    cut = tmp_path / "cut"
    cut.write_bytes(raw[: hs + cs * 3])                       # drop the final short chunk
    with pytest.raises(vault.VaultError):
        vault.decrypt_file(cut, tmp_path / "o2", PW)
    swapped = tmp_path / "sw"
    swapped.write_bytes(raw[:hs] + raw[hs + cs: hs + 2 * cs] + raw[hs: hs + cs] + raw[hs + 2 * cs:])
    with pytest.raises(vault.VaultError):
        vault.decrypt_file(swapped, tmp_path / "o3", PW)


def test_exact_chunk_multiple(tmp_path, monkeypatch):
    monkeypatch.setattr(vault, "N_LOG2", 10)
    monkeypatch.setattr(vault, "CHUNK", 4096)
    for n in (0, 1, 4096, 8192):
        src, enc, out = tmp_path / f"p{n}", tmp_path / f"e{n}", tmp_path / f"o{n}"
        src.write_bytes(os.urandom(n))
        vault.encrypt_file(src, enc, PW)
        vault.decrypt_file(enc, out, PW)
        assert out.read_bytes() == src.read_bytes()


def test_garbage_and_hostile_header(tmp_path):
    for i, blob in enumerate([b"", b"x" * 10, b"NOTAVAULTFILE!" + bytes(60)]):
        f = tmp_path / f"g{i}"
        f.write_bytes(blob)
        with pytest.raises(vault.VaultError):
            vault.decrypt_file(f, tmp_path / "out", PW)
    hdr = vault._HEADER.pack(vault.MAGIC, 31, 8, 1, bytes(16), bytes(4), 1 << 20)   # absurd scrypt cost
    f = tmp_path / "h"
    f.write_bytes(hdr + bytes(100))
    with pytest.raises(vault.VaultError, match="unsupported"):
        vault.decrypt_file(f, tmp_path / "out", PW)


def test_unicode_passphrase_normalised(client):
    make_inv(client)
    lock(client, pw="pässwörd-longé")
    r = client.post("/api/vault/unlock", json={"passphrase": "pässwörd-longé"})
    assert r.status_code == 200


def test_refused_while_running(client):
    from app import main
    make_inv(client)
    main._running.add(99)
    try:
        assert lock(client).status_code == 409
    finally:
        main._running.discard(99)
    main._ai_jobs[99] = object()
    try:
        assert lock(client).status_code == 409
    finally:
        main._ai_jobs.pop(99)
    assert db.db_path().exists()


def test_safety_copies_must_be_confirmed_then_deleted(client, tmp_path):
    make_inv(client)
    copy = tmp_path / "pre_restore_20260101.sqlite3"
    copy.write_bytes(db.db_path().read_bytes())
    r = lock(client)
    assert r.status_code == 422 and "safety" in r.json()["detail"]
    assert copy.exists() and db.db_path().exists()
    assert client.get("/api/vault/status").json()["safety_copies"] == 1
    assert lock(client, delete_safety_copies=True).status_code == 200
    assert not copy.exists()


def test_failed_verification_deletes_nothing(client, monkeypatch):
    make_inv(client)
    monkeypatch.setattr(vault, "decrypt_file", lambda *a, **k: "0" * 64)
    r = lock(client)
    assert r.status_code == 422
    assert db.db_path().exists() and not db.vault_path().exists()
    assert client.get("/api/investigations").status_code == 200       # not left frozen


def test_encryption_failure_leaves_db_usable(client, monkeypatch):
    make_inv(client)
    def boom(*a, **k): raise OSError("disk full")
    monkeypatch.setattr(vault, "encrypt_file", boom)
    with pytest.raises(OSError):
        lock(client)
    assert db.db_path().exists() and not list(db.data_dir().glob("*.tmp"))
    assert client.get("/api/investigations").status_code == 200


def test_busy_connection_blocks_lock(client):
    make_inv(client)
    with db.conn():
        assert db.freeze(timeout=0.2) is False
    assert client.get("/api/investigations").status_code == 200       # unfrozen after the failed freeze


def test_unlock_rejects_non_database_plaintext(client, tmp_path, monkeypatch):
    junk = tmp_path / "junk"
    junk.write_bytes(b"not a database" * 100)
    vault.encrypt_file(junk, db.vault_path(), PW)
    for f in tmp_path.glob("ai_osint.sqlite3*"):
        if f.suffix != ".vault":
            f.unlink()
    assert db.is_locked()
    r = client.post("/api/vault/unlock", json={"passphrase": PW})
    assert r.status_code == 422 and db.vault_path().exists() and not db.db_path().exists()


def test_status_without_library(client, monkeypatch):
    monkeypatch.setattr(vault, "AVAILABLE", False)
    assert client.get("/api/vault/status").json()["available"] is False
    make_inv(client)
    r = lock(client)
    assert r.status_code == 422 and "cryptography" in r.json()["detail"]


def test_audit_records_lock_cycle(client):
    make_inv(client)
    lock(client)
    client.post("/api/vault/unlock", json={"passphrase": PW})
    with db.conn() as con:
        acts = [r["action"] for r in con.execute("SELECT action FROM audit_log")]
    assert "vault_locking" in acts and "vault_unlocked" in acts


def test_direct_db_access_refused_while_locked(client):
    make_inv(client)
    lock(client)
    with pytest.raises(db.DatabaseLocked):
        with db.conn():
            pass
    with pytest.raises(db.DatabaseLocked):
        db.init_db()
    assert not db.db_path().exists()


# ---------------------------------------------------------------- encrypted backups
def enc_backup(c, pw=PW, confirm=None):
    return c.post("/api/backup/encrypted", json={"passphrase": pw, "confirm": pw if confirm is None else confirm})


def test_encrypted_backup_is_not_readable_and_restores(client, tmp_path):
    make_inv(client)
    r = enc_backup(client)
    assert r.status_code == 200 and r.headers["content-disposition"].endswith('.sqlite3.vault"')
    blob = r.content
    assert blob.startswith(vault.MAGIC) and b"Acme check" not in blob and b"SQLite format" not in blob
    client.delete("/api/investigations/1")
    assert client.get("/api/investigations").json() == []
    bad = client.post("/api/restore?confirm=replace", content=blob, headers={"X-Backup-Passphrase": "wrong wrong wrong"})
    assert bad.status_code == 422 and "Wrong passphrase" in bad.json()["detail"]
    none = client.post("/api/restore?confirm=replace", content=blob)
    assert none.status_code == 422 and "encrypted" in none.json()["detail"]
    assert client.get("/api/investigations").json() == []                        # nothing changed by the refusals
    dry = client.post("/api/restore", content=blob, headers={"X-Backup-Passphrase": PW})
    assert dry.status_code == 200 and dry.json()["dry_run"] is True
    ok = client.post("/api/restore?confirm=replace", content=blob, headers={"X-Backup-Passphrase": PW})
    assert ok.status_code == 200, ok.text
    assert client.get("/api/investigations").json()[0]["title"] == "Acme check"
    assert not list(tmp_path.glob("*.dec")) and not list(tmp_path.glob("upload_*"))


def test_encrypted_backup_rules_and_tamper(client, tmp_path):
    make_inv(client)
    assert enc_backup(client, confirm="nope nope nope").status_code == 422
    assert enc_backup(client, pw="short").status_code == 422
    blob = bytearray(enc_backup(client).content)
    blob[-5] ^= 1
    r = client.post("/api/restore?confirm=replace", content=bytes(blob), headers={"X-Backup-Passphrase": PW})
    assert r.status_code == 422
    assert not list(tmp_path.glob("*.dec")) and not list(tmp_path.glob("upload_*"))
    assert client.get("/api/investigations").json()[0]["title"] == "Acme check"


def test_encrypted_backup_without_library(client, monkeypatch):
    monkeypatch.setattr(vault, "AVAILABLE", False)
    r = enc_backup(client)
    assert r.status_code == 422 and "cryptography" in r.json()["detail"]


def test_backup_refused_while_locked(client):
    make_inv(client)
    lock(client)
    assert client.get("/api/backup").status_code == 423
    assert enc_backup(client).status_code == 423
