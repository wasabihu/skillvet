"""Zero-dependency content-addressed incremental scan cache for skillvet (Python 3.9+).

Keys entries strictly by SHA-256 of raw file bytes + engine/rule fingerprint + scan context
flags so there is zero stale-mtime hazard, duplicate files across directories hit immediately,
and relative finding paths are always reconstructed per caller without cross-path leakage.

Concurrency & fail-safe design:
  - Designed for single-writer parent-process I/O (parallel workers perform pure compute and
    never open SQLite), plus WAL + busy_timeout for safe multi-process CLI invocations.
  - Fails safe silently on read-only, unwritable, symlinked, or corrupted cache storage.
  - Respects `SKILLVET_NO_CACHE=1` and `SKILLVET_CACHE_DIR=<path>`.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import sys
import time
from pathlib import Path
from typing import Any, Sequence

CACHE_SCHEMA_VERSION = "skillvet-cache-v1"
CACHE_DB_FILENAME = "scan_cache_v1.sqlite3"
REL_PATH_SENTINEL = "\x00SKILLVET_REL\x00"
_SQLITE_CHUNK_SIZE = 450

_ENGINE_FINGERPRINT_CACHE: dict[str, str] = {}


def is_cache_disabled() -> bool:
    """Return True when caching is disabled via SKILLVET_NO_CACHE."""
    val = os.environ.get("SKILLVET_NO_CACHE", "").strip().lower()
    return val in ("1", "true", "yes", "on")


def default_cache_dir() -> Path:
    """Return the platform-appropriate user cache directory for skillvet."""
    override = os.environ.get("SKILLVET_CACHE_DIR", "").strip()
    if override:
        return Path(override).expanduser()
    xdg = os.environ.get("XDG_CACHE_HOME", "").strip()
    if xdg:
        return Path(xdg).expanduser() / "skillvet"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Caches" / "skillvet"
    if os.name == "nt":
        local_app = os.environ.get("LOCALAPPDATA", "").strip()
        base = Path(local_app) if local_app else (Path.home() / "AppData" / "Local")
        return base / "skillvet" / "Cache"
    return Path.home() / ".cache" / "skillvet"


def get_engine_fingerprint(scanner_file: Path | str | None = None, version: str = "") -> str:
    """Compute a deterministic rule/engine fingerprint that invalidates on any scanner edit."""
    key = f"{scanner_file or ''}|{version}"
    cached = _ENGINE_FINGERPRINT_CACHE.get(key)
    if cached is not None:
        return cached

    h = hashlib.sha256()
    h.update(CACHE_SCHEMA_VERSION.encode("utf-8"))
    h.update(b"\x00")
    h.update(version.encode("utf-8"))
    h.update(b"\x00")
    if scanner_file is not None:
        try:
            raw = Path(scanner_file).read_bytes()
            h.update(raw)
        except OSError:
            h.update(b"no-source-bytes")
    digest = h.hexdigest()[:32]
    _ENGINE_FINGERPRINT_CACHE[key] = digest
    return digest


def sha256_bytes(raw: bytes) -> str:
    """Return hex SHA-256 digest of raw file bytes."""
    return hashlib.sha256(raw).hexdigest()


def make_cache_key(
    content_sha256: str,
    engine_fingerprint: str,
    context: Sequence[Any],
) -> str:
    """Build a collision-free cache key from content hash, engine fingerprint, and scan context."""
    ctx_json = json.dumps(list(context), separators=(",", ":"), ensure_ascii=True)
    raw_key = f"{engine_fingerprint}\x00{content_sha256}\x00{ctx_json}".encode("utf-8")
    return hashlib.sha256(raw_key).hexdigest()


def encode_snippet_for_cache(snippet: str, rel_path: str) -> str:
    """Strip caller-specific rel_path prefix from synthetic snippets before caching."""
    if rel_path and snippet.startswith(rel_path):
        rest = snippet[len(rel_path):]
        if rest in (" (not reviewed)", " (home dir + sensitive credential read)"):
            return REL_PATH_SENTINEL + rest
    return snippet


def decode_snippet_from_cache(snippet: str, rel_path: str) -> str:
    """Restore caller-specific rel_path prefix on synthetic cached snippets."""
    if snippet.startswith(REL_PATH_SENTINEL):
        return rel_path + snippet[len(REL_PATH_SENTINEL):]
    return snippet


def _safe_unlink_non_symlink(path: Path) -> None:
    try:
        if path.exists() and not path.is_symlink():
            path.unlink()
    except OSError:
        pass


def _is_corrupt_db_error(exc: sqlite3.Error) -> bool:
    """Distinguish genuine SQLite file corruption from readonly/permission/lock operational errors."""
    if isinstance(exc, sqlite3.OperationalError):
        msg = str(exc).lower()
        return any(
            tok in msg
            for tok in ("malformed", "not a database", "corrupt", "file is encrypted", "disk image")
        )
    return isinstance(exc, sqlite3.DatabaseError)


class ScanCache:
    """SQLite-backed content-addressed scan cache with silent fail-safe behavior."""

    def __init__(
        self,
        cache_dir: Path | None = None,
        *,
        enabled: bool = True,
        max_entries: int = 50_000,
    ) -> None:
        self.max_entries = max(100, int(max_entries))
        self.enabled = False
        self._conn: sqlite3.Connection | None = None
        self._db_path: Path | None = None

        if not enabled or is_cache_disabled():
            return

        target_dir = cache_dir if cache_dir is not None else default_cache_dir()
        self._db_path = target_dir / CACHE_DB_FILENAME
        self._open_with_recovery(target_dir)

    def _open_with_recovery(self, target_dir: Path) -> None:
        assert self._db_path is not None
        for attempt in range(2):
            try:
                if target_dir.is_symlink():
                    # Allow symlinked parent dirs only if target is an existing directory,
                    # but never create or follow a symlinked DB file itself.
                    if not target_dir.is_dir():
                        return
                else:
                    target_dir.mkdir(parents=True, exist_ok=True)
                    if os.name != "nt":
                        try:
                            os.chmod(target_dir, 0o700)
                        except OSError:
                            pass

                if self._db_path.is_symlink():
                    return

                existed = self._db_path.exists()
                conn = sqlite3.connect(
                    str(self._db_path),
                    timeout=5.0,
                    isolation_level=None,
                )
                try:
                    conn.execute("PRAGMA busy_timeout=5000")
                    conn.execute("PRAGMA journal_mode=WAL")
                    conn.execute("PRAGMA synchronous=NORMAL")
                    conn.execute(
                        "CREATE TABLE IF NOT EXISTS scan_entries ("
                        "cache_key TEXT PRIMARY KEY, "
                        "payload TEXT NOT NULL, "
                        "last_used INTEGER NOT NULL"
                        ")"
                    )
                    conn.execute(
                        "CREATE INDEX IF NOT EXISTS idx_scan_entries_last_used "
                        "ON scan_entries(last_used)"
                    )
                except Exception:
                    conn.close()
                    raise

                if not existed and os.name != "nt":
                    try:
                        os.chmod(self._db_path, 0o600)
                    except OSError:
                        pass

                self._conn = conn
                self.enabled = True
                return
            except sqlite3.Error as exc:
                if _is_corrupt_db_error(exc):
                    self._reset_corrupt_db()
                    if attempt == 0:
                        continue
                self.enabled = False
                return
            except (OSError, ValueError):
                self.enabled = False
                return

    def _reset_corrupt_db(self) -> None:
        self.close()
        if self._db_path is None:
            return
        _safe_unlink_non_symlink(self._db_path)
        _safe_unlink_non_symlink(Path(str(self._db_path) + "-wal"))
        _safe_unlink_non_symlink(Path(str(self._db_path) + "-shm"))

    def close(self) -> None:
        conn = self._conn
        self._conn = None
        self.enabled = False
        if conn is not None:
            try:
                conn.close()
            except sqlite3.Error:
                pass

    def __enter__(self) -> ScanCache:
        return self

    def __exit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> None:
        self.close()

    def get_many(self, keys: Sequence[str]) -> dict[str, tuple[list[list[Any]], list[str]]]:
        """Batch-fetch cached `(findings_rows, external_domains)` for `keys`."""
        if not self.enabled or self._conn is None or not keys:
            return {}
        unique_keys = list(dict.fromkeys(keys))
        out: dict[str, tuple[list[list[Any]], list[str]]] = {}
        try:
            for start in range(0, len(unique_keys), _SQLITE_CHUNK_SIZE):
                chunk = unique_keys[start : start + _SQLITE_CHUNK_SIZE]
                placeholders = ",".join("?" for _ in chunk)
                cur = self._conn.execute(
                    f"SELECT cache_key, payload FROM scan_entries WHERE cache_key IN ({placeholders})",
                    chunk,
                )
                for k, payload in cur.fetchall():
                    try:
                        obj = json.loads(payload)
                        if (
                            isinstance(obj, dict)
                            and isinstance(obj.get("f"), list)
                            and isinstance(obj.get("d"), list)
                        ):
                            out[str(k)] = (obj["f"], [str(x) for x in obj["d"]])
                    except (ValueError, TypeError):
                        continue
        except sqlite3.Error as exc:
            if _is_corrupt_db_error(exc):
                self._reset_corrupt_db()
            return {}
        except OSError:
            return {}
        return out

    def get_one(self, key: str) -> tuple[list[list[Any]], list[str]] | None:
        """Fetch a single cached entry or None on miss/error."""
        return self.get_many([key]).get(key)

    def put_many(self, items: Sequence[tuple[str, list[list[Any]], list[str]]]) -> None:
        """Batch-insert `(cache_key, findings_rows, external_domains)` in one transaction."""
        if not self.enabled or self._conn is None or not items:
            return
        now = int(time.time())
        rows: list[tuple[str, str, int]] = []
        for key, findings_rows, domains in items:
            payload = json.dumps(
                {"f": findings_rows, "d": domains},
                separators=(",", ":"),
                ensure_ascii=False,
            )
            rows.append((key, payload, now))

        in_tx = False
        try:
            self._conn.execute("BEGIN IMMEDIATE")
            in_tx = True
            self._conn.executemany(
                "INSERT OR REPLACE INTO scan_entries(cache_key, payload, last_used) VALUES (?, ?, ?)",
                rows,
            )
            if len(rows) >= 32:
                count_row = self._conn.execute("SELECT COUNT(*) FROM scan_entries").fetchone()
                total = int(count_row[0]) if count_row else 0
                if total > self.max_entries:
                    excess = total - int(self.max_entries * 0.85)
                    if excess > 0:
                        self._conn.execute(
                            "DELETE FROM scan_entries WHERE cache_key IN ("
                            "SELECT cache_key FROM scan_entries ORDER BY last_used ASC LIMIT ?"
                            ")",
                            (excess,),
                        )
            self._conn.execute("COMMIT")
            in_tx = False
        except sqlite3.Error as exc:
            if in_tx and self._conn is not None:
                try:
                    self._conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
            if _is_corrupt_db_error(exc):
                self._reset_corrupt_db()
        except OSError:
            if in_tx and self._conn is not None:
                try:
                    self._conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass

    def put_one(self, key: str, findings_rows: list[list[Any]], domains: list[str]) -> None:
        """Insert a single cached entry."""
        self.put_many([(key, findings_rows, domains)])
