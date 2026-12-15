"""Local Mist profile registry. Only SHA-256 digests of access keys are stored."""

from contextlib import closing, contextmanager
from hashlib import sha256
import os
from pathlib import Path
import re
import sqlite3


class ProfileExists(ValueError):
    pass


class UnknownProfile(ValueError):
    pass


class RegistryUnavailable(ValueError):
    pass


class RegistryBusy(RegistryUnavailable):
    """The snapshot is temporarily locked. Other failures must still fail closed."""


def _check_name(name):
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", name):
        raise ValueError("profile name must start with an ASCII letter or digit and contain "
                         "1-64 ASCII letters, digits, dots, underscores or hyphens")


def _insert(db, name, raw_key):
    _check_name(name)
    if not isinstance(raw_key, bytes) or len(raw_key) != 32:
        raise ValueError("access key must be 32 bytes")
    try:
        db.execute("INSERT INTO profiles(name, key_digest, enabled) VALUES (?, ?, 1)",
                   (name, sha256(raw_key).digest()))
    except sqlite3.IntegrityError as exc:
        raise ProfileExists("profile name or key already exists") from exc


@contextmanager
def _connection(path, *, write=False):
    # The default SQLite open mode would silently create a missing registry.
    uri = Path(path).absolute().as_uri() + ("?mode=rw" if write else "?mode=ro")
    try:
        with closing(sqlite3.connect(uri, uri=True, isolation_level=None, timeout=5.0 if write else 0.1)) as db:
            db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            yield db
            db.commit()
    except sqlite3.Error as exc:
        # Use the SQLite result, not a localized diagnostic. Include extended
        # BUSY/LOCKED codes but never treat I/O or integrity errors as contention.
        if not write and (getattr(exc, "sqlite_errorcode", 0) & 255) in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
            raise RegistryBusy("Mist registry is locked") from exc
        raise RegistryUnavailable(f"cannot access Mist registry: {exc}") from exc


def initialize(path, name, raw_key):
    """Create an exclusively owned registry containing the initial profile."""
    path = Path(path)
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
    os.close(fd)
    try:
        with _connection(path, write=True) as db:
            db.execute("""CREATE TABLE profiles (
                name TEXT PRIMARY KEY NOT NULL,
                key_digest BLOB NOT NULL UNIQUE
                    CHECK(typeof(key_digest) = 'blob' AND length(key_digest) = 32),
                enabled INTEGER NOT NULL CHECK(enabled IN (0, 1))
            ) WITHOUT ROWID""")
            db.execute("PRAGMA user_version = 1")
            _insert(db, name, raw_key)
    except BaseException:
        path.unlink()
        raise


def _check_version(db):
    if db.execute("PRAGMA user_version").fetchone() != (1,):
        raise ValueError("unsupported Mist registry format")
    if db.execute("PRAGMA journal_mode").fetchone() != ("delete",):
        raise ValueError("Mist registry requires SQLite DELETE journal mode")


def _rows(path):
    with _connection(path) as db:
        _check_version(db)
        rows = db.execute("SELECT name, key_digest, enabled FROM profiles ORDER BY name").fetchall()
    for name, digest, enabled in rows:
        _check_name(name)
        if not isinstance(digest, bytes) or len(digest) != 32 or enabled not in (0, 1):
            raise ValueError("invalid Mist registry record")
    return rows


def load_keys(path):
    """Read a committed snapshot of enabled access-key digests."""
    return frozenset(digest for _, digest, enabled in _rows(path) if enabled)


def list_profiles(path):
    return [(name, bool(enabled)) for name, _, enabled in _rows(path)]


@contextmanager
def issuing(path, name, raw_key):
    """Reserve a name, then commit its key only after its bundle was published."""
    with _connection(path, write=True) as db:
        _check_version(db)
        _insert(db, name, raw_key)
        yield


def revoke(path, name):
    _check_name(name)
    with _connection(path, write=True) as db:
        _check_version(db)
        if not db.execute("UPDATE profiles SET enabled = 0 WHERE name = ?", (name,)).rowcount:
            raise UnknownProfile("unknown profile name")
