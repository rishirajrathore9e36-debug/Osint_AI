"""Passphrase vault: encrypt the whole database file while the workbench is LOCKED.

What it protects: the data folder if it is copied or the computer is lost while the workbench is locked (or the app is
closed after locking). What it does NOT protect: while UNLOCKED the database is an ordinary readable file; reports and
backups you download are plain; deleted plaintext can remain recoverable on SSDs and journaling file systems (best-effort
overwrite only). Full-disk encryption (FileVault / BitLocker / LUKS) is the stronger layer; this is an extra one.
There is NO recovery: a forgotten passphrase means the data cannot be read.

Format: header | chunk*. AES-256-GCM in 1 MiB chunks (STREAM construction): the nonce is a random prefix + a counter, and
the header plus a "last chunk" flag are authenticated, so edits, reordering and truncation are all detected. The key comes
from the passphrase with scrypt (n=2^15, r=8, p=1) and a random salt. Requires the optional `cryptography` package.
"""
from __future__ import annotations

import hashlib
import os
import sqlite3
import struct
import threading
import time
import unicodedata
from pathlib import Path

from . import db

try:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    AVAILABLE = True
except ImportError:          # optional dependency
    AVAILABLE = False

MAGIC = b"AIOSINTVAULT\x01"
CHUNK = 1 << 20
N_LOG2, R, P = 15, 8, 1
MIN_PASSPHRASE = 10
_HEADER = struct.Struct(">13sBBB16s4sI")          # magic, n_log2, r, p, salt, nonce prefix, chunk size
_lock = threading.Lock()


class VaultError(ValueError):
    """Safe to show to the user."""


def _require() -> None:
    if not AVAILABLE:
        raise VaultError("Locking needs the optional 'cryptography' package. Install it with: pip install cryptography")


def _key(passphrase: str, salt: bytes, n_log2: int, r: int, p: int) -> bytes:
    pw = unicodedata.normalize("NFKC", passphrase).encode("utf-8")
    return hashlib.scrypt(pw, salt=salt, n=2 ** n_log2, r=r, p=p, dklen=32, maxmem=256 * 1024 * 1024)


def _nonce(prefix: bytes, counter: int) -> bytes:
    return prefix + counter.to_bytes(8, "big")


def encrypt_file(src: Path, dst: Path, passphrase: str) -> str:
    """Encrypt src into dst. Returns the SHA-256 of the plaintext (for read-back verification)."""
    salt, prefix = os.urandom(16), os.urandom(4)
    header = _HEADER.pack(MAGIC, N_LOG2, R, P, salt, prefix, CHUNK)
    aes = AESGCM(_key(passphrase, salt, N_LOG2, R, P))
    digest = hashlib.sha256()
    with open(src, "rb") as fin, open(dst, "wb") as fout:
        fout.write(header)
        counter, cur = 0, fin.read(CHUNK)
        while True:
            nxt = fin.read(CHUNK) if len(cur) == CHUNK else b""
            last = not nxt
            digest.update(cur)
            fout.write(aes.encrypt(_nonce(prefix, counter), cur, header + (b"\x01" if last else b"\x00")))
            if last:
                break
            counter, cur = counter + 1, nxt
        fout.flush()
        os.fsync(fout.fileno())
    return digest.hexdigest()


def decrypt_file(src: Path, dst: Path, passphrase: str) -> str:
    """Decrypt src into dst (a new file). Returns the SHA-256 of the plaintext. Raises VaultError."""
    _require()
    try:
        with open(src, "rb") as fin:
            header = fin.read(_HEADER.size)
            if len(header) != _HEADER.size:
                raise VaultError("The vault file is damaged (too short).")
            magic, n_log2, r, p, salt, prefix, chunk = _HEADER.unpack(header)
            if magic != MAGIC:
                raise VaultError("This is not an AI-OSINT vault file.")
            if not (10 <= n_log2 <= 20 and 1 <= r <= 16 and 1 <= p <= 4 and 4096 <= chunk <= 8 * CHUNK):
                raise VaultError("The vault file has unsupported settings.")
            aes = AESGCM(_key(passphrase, salt, n_log2, r, p))
            digest = hashlib.sha256()
            size = chunk + 16
            with open(dst, "wb") as fout:
                counter, cur = 0, fin.read(size)
                if not cur:
                    raise VaultError("The vault file is damaged (no data).")
                while True:
                    nxt = fin.read(size) if len(cur) == size else b""
                    last = not nxt
                    try:
                        plain = aes.decrypt(_nonce(prefix, counter), cur, header + (b"\x01" if last else b"\x00"))
                    except InvalidTag:
                        raise VaultError("Wrong passphrase, or the vault file is damaged.") from None
                    digest.update(plain)
                    fout.write(plain)
                    if last:
                        break
                    counter, cur = counter + 1, nxt
                fout.flush()
                os.fsync(fout.fileno())
        return digest.hexdigest()
    except OSError as exc:
        raise VaultError(f"Could not read or write the vault: {exc.strerror or exc}") from None


def shred(path: Path) -> None:
    """Best-effort overwrite then delete. (SSDs and journaling file systems may keep remnants: use full-disk encryption too.)"""
    try:
        size = path.stat().st_size
        with open(path, "r+b") as fh:
            left = size
            zeros = bytes(CHUNK)
            while left > 0:
                fh.write(zeros[: min(left, CHUNK)])
                left -= CHUNK
            fh.flush()
            os.fsync(fh.fileno())
    except OSError:
        pass
    path.unlink(missing_ok=True)


def safety_copies() -> list[Path]:
    return sorted(db.data_dir().glob("pre_restore_*.sqlite3"))


def status() -> dict:
    locked = db.is_locked()
    return {"available": AVAILABLE, "locked": locked, "safety_copies": 0 if locked else len(safety_copies()),
            "min_passphrase": MIN_PASSPHRASE}


def lock(passphrase: str, confirm: str, delete_safety_copies: bool = False) -> dict:
    _require()
    if passphrase != confirm:
        raise VaultError("The two passphrases do not match.")
    if len(passphrase) < MIN_PASSPHRASE:
        raise VaultError(f"Use a passphrase of at least {MIN_PASSPHRASE} characters.")
    with _lock:
        if db.is_locked():
            raise VaultError("Already locked.")
        copies = safety_copies()
        if copies and not delete_safety_copies:
            raise VaultError(f"{len(copies)} plain safety copy(ies) from earlier restores (pre_restore_*.sqlite3) are in the data folder "
                             "and would stay readable. Confirm that they may be deleted, or delete them yourself first.")
        dbp, vp = db.db_path(), db.vault_path()
        snap, tmp = dbp.with_name("lock_snapshot.tmp"), vp.with_name(vp.name + ".tmp")
        db.audit(None, "vault_locking", "workbench is being locked with a passphrase")
        if not db.freeze():
            raise VaultError("The workbench is busy. Try again in a moment.")
        try:
            src = sqlite3.connect(dbp)
            try:
                src.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                dst = sqlite3.connect(snap)
                try:
                    src.backup(dst)
                finally:
                    dst.close()
            finally:
                src.close()
            want = encrypt_file(snap, tmp, passphrase)
            check = tmp.with_name("lock_verify.tmp")
            try:
                got = decrypt_file(tmp, check, passphrase)         # prove the vault opens BEFORE deleting anything
            finally:
                shred(check)
            if got != want:
                raise VaultError("Verification of the encrypted copy failed; nothing was deleted.")
            os.replace(tmp, vp)
            for f in (dbp, dbp.with_name(dbp.name + "-wal"), dbp.with_name(dbp.name + "-shm"), *copies):
                shred(f)
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
        finally:
            shred(snap)
            db.unfreeze()
        return {"locked": True, "deleted_safety_copies": len(copies)}


def unlock(passphrase: str) -> dict:
    _require()
    with _lock:
        if not db.is_locked():
            raise VaultError("The workbench is not locked.")
        dbp, vp = db.db_path(), db.vault_path()
        tmp = dbp.with_name("unlock.tmp")
        try:
            try:
                decrypt_file(vp, tmp, passphrase)
            except VaultError:
                time.sleep(1)                                       # slow down guessing
                raise
            try:
                chk = sqlite3.connect(f"{tmp.as_uri()}?mode=ro", uri=True)
                try:
                    ok = chk.execute("PRAGMA quick_check").fetchone()[0] == "ok"
                finally:
                    chk.close()
            except sqlite3.Error:
                ok = False
            if not ok:
                raise VaultError("The decrypted data is not a valid database; the vault was left untouched.")
            os.replace(tmp, dbp)
        except BaseException:
            shred(tmp)
            raise
        vp.unlink(missing_ok=True)
    db.init_db()
    db.audit(None, "vault_unlocked", "workbench unlocked with the passphrase")
    return {"locked": False}
