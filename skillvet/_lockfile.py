"""Merkle integrity lockfile (`.skillvet-lock.json`) and default read-only install hardening.

Provides:
  - Deterministic SHA-256 file hashing and Merkle root calculation over sorted `(rel_path, sha256)`
  - Atomic `.skillvet-lock.json` read/update/write (schema v1) via temp file + `os.replace`
  - Default POSIX read-only hardening (`chmod -R a-w`, preserving execute bits) and safe
    unlock/re-lock helpers for `--force` upgrades (graceful degradation on Windows)
  - `verify_lockfile(target_dir)` detecting modified files, missing files, injected untracked
    files, unexpected or escaping symlinks, writable permission drift, and corrupt lockfiles
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile
from typing import Any, Optional

from . import __version__
from ._fs_boundary import check_contained_symlink

LOCKFILE_NAME = ".skillvet-lock.json"
LOCKFILE_SCHEMA_VERSION = 1

_POSIX_WRITE_BITS = stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH
_HASH_CHUNK_BYTES = 65536


class LockfileError(RuntimeError):
    """Raised when `.skillvet-lock.json` cannot be safely read, validated, or written."""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _validate_skill_key(key: str) -> None:
    """Reject empty or traversal skill keys inside `.skillvet-lock.json`."""
    if not key or key in (".", "..") or "/" in key or "\\" in key or "\x00" in key:
        raise LockfileError(f"Invalid skill key in {LOCKFILE_NAME}: {key!r}")


def compute_file_sha256(path: Path) -> str:
    """Stream-compute lowercase SHA-256 hex digest of a regular file."""
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(_HASH_CHUNK_BYTES)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def compute_merkle_root(
    file_hashes: dict[str, str],
    symlinks: Optional[dict[str, str]] = None,
) -> str:
    """Compute a deterministic SHA-256 Merkle root over sorted `(rel_path, file_sha256)` pairs.

    When legitimate internal symlinks are present, they are bound into the root after files
    under a distinct `L\\0` domain tag so modifying or injecting symlinks invalidates the root.
    """
    h = hashlib.sha256()
    for rel_path in sorted(file_hashes):
        digest = file_hashes[rel_path]
        h.update(f"{rel_path}\0{digest}\n".encode("utf-8"))
    if symlinks:
        for rel_path in sorted(symlinks):
            target = symlinks[rel_path]
            h.update(f"L\0{rel_path}\0{target}\n".encode("utf-8"))
    return h.hexdigest()


def is_tree_readonly_root(root: Path) -> bool:
    """Return True if `root` currently appears read-only (no owner write bit on POSIX)."""
    try:
        st = root.lstat()
    except OSError:
        return False
    if os.name == "posix":
        return (stat.S_IMODE(st.st_mode) & stat.S_IWUSR) == 0
    return False


def make_tree_readonly(root: Path) -> bool:
    """Apply default read-only hardening (`chmod -R a-w` preserving execute bits) without following symlinks.

    On POSIX, strips user/group/other write bits on all regular files and directories bottom-up
    (children before parents so parent directories remain traversable while locking children).
    On Windows, degrades gracefully by setting read-only on regular files only.
    Returns True if read-only hardening was applied cleanly.
    """
    if not root.exists() or root.is_symlink():
        return False

    dirs_to_lock: list[tuple[Path, int]] = []
    stack: list[Path] = [root]

    while stack:
        cur = stack.pop()
        try:
            st_cur = cur.lstat()
        except OSError:
            continue
        if stat.S_ISLNK(st_cur.st_mode) or not stat.S_ISDIR(st_cur.st_mode):
            continue
        dirs_to_lock.append((cur, stat.S_IMODE(st_cur.st_mode)))
        try:
            with os.scandir(cur) as it:
                entries = list(it)
        except OSError:
            continue

        for entry in entries:
            try:
                if entry.is_symlink():
                    continue
                st = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            entry_path = Path(entry.path)
            if stat.S_ISDIR(st.st_mode):
                stack.append(entry_path)
            elif stat.S_ISREG(st.st_mode):
                try:
                    if os.name == "posix":
                        new_mode = stat.S_IMODE(st.st_mode) & ~_POSIX_WRITE_BITS
                        os.chmod(entry_path, new_mode)
                    else:
                        os.chmod(entry_path, stat.S_IREAD)
                except OSError:
                    pass

    if os.name == "posix":
        # Lock deepest directories first so parent traversal stays allowed until the end.
        for d_path, orig_mode in reversed(dirs_to_lock):
            try:
                os.chmod(d_path, orig_mode & ~_POSIX_WRITE_BITS)
            except OSError:
                pass
    return True


def make_tree_writable(root: Path) -> None:
    """Temporarily restore owner write permissions top-down (for `--force` upgrade or cleanup)."""
    if not root.exists() or root.is_symlink():
        return

    stack: list[Path] = [root]
    while stack:
        cur = stack.pop()
        try:
            st_cur = cur.lstat()
        except OSError:
            continue
        if stat.S_ISLNK(st_cur.st_mode):
            continue
        if stat.S_ISDIR(st_cur.st_mode):
            try:
                if os.name == "posix":
                    os.chmod(cur, stat.S_IMODE(st_cur.st_mode) | stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR)
                else:
                    os.chmod(cur, stat.S_IREAD | stat.S_IWRITE)
            except OSError:
                pass
            try:
                with os.scandir(cur) as it:
                    entries = list(it)
            except OSError:
                continue
            for entry in entries:
                try:
                    if entry.is_symlink():
                        continue
                    st = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                entry_path = Path(entry.path)
                if stat.S_ISDIR(st.st_mode):
                    stack.append(entry_path)
                elif stat.S_ISREG(st.st_mode):
                    try:
                        if os.name == "posix":
                            os.chmod(entry_path, stat.S_IMODE(st.st_mode) | stat.S_IWUSR)
                        else:
                            os.chmod(entry_path, stat.S_IREAD | stat.S_IWRITE)
                    except OSError:
                        pass
        elif stat.S_ISREG(st_cur.st_mode):
            try:
                if os.name == "posix":
                    os.chmod(cur, stat.S_IMODE(st_cur.st_mode) | stat.S_IWUSR)
                else:
                    os.chmod(cur, stat.S_IREAD | stat.S_IWRITE)
            except OSError:
                pass


def rmtree_force(path: Path) -> None:
    """Remove `path` recursively even when files or directories inside are read-only."""
    if not path.exists() and not path.is_symlink():
        return
    if path.is_symlink():
        try:
            path.unlink()
        except OSError:
            pass
        return

    make_tree_writable(path)

    def _handle_err(func: Any, target: str, _exc: Any) -> None:
        try:
            parent = os.path.dirname(target)
            if parent and os.path.isdir(parent) and not os.path.islink(parent):
                if os.name == "posix":
                    os.chmod(parent, os.lstat(parent).st_mode | stat.S_IWUSR | stat.S_IXUSR)
                else:
                    os.chmod(parent, stat.S_IWRITE)
            if not os.path.islink(target):
                if os.name == "posix":
                    st = os.lstat(target)
                    add_bits = stat.S_IWUSR | (stat.S_IXUSR if stat.S_ISDIR(st.st_mode) else 0)
                    os.chmod(target, stat.S_IMODE(st.st_mode) | add_bits)
                else:
                    os.chmod(target, stat.S_IWRITE)
            func(target)
        except OSError:
            pass

    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=_handle_err)
    else:
        shutil.rmtree(path, onerror=_handle_err)


def inspect_installed_skill_tree(skill_dir: Path) -> dict[str, Any]:
    """Single-pass walk of an installed skill directory computing hashes, symlinks, and write-bit status."""
    skill_real = skill_dir.resolve()
    file_hashes: dict[str, str] = {}
    symlinks: dict[str, str] = {}
    symlink_escapes: list[tuple[str, str, str]] = []
    special_files: list[str] = []
    writable_paths: list[str] = []

    if os.name == "posix":
        try:
            root_mode = stat.S_IMODE(skill_dir.lstat().st_mode)
            if root_mode & _POSIX_WRITE_BITS:
                writable_paths.append(".")
        except OSError:
            pass

    stack: list[tuple[Path, Path]] = [(skill_dir, Path("."))]
    while stack:
        cur, rel_dir = stack.pop()
        try:
            with os.scandir(cur) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError as exc:
            raise LockfileError(f"Failed to read installed skill directory `{cur}`: {exc}") from exc

        for entry in entries:
            entry_path = Path(entry.path)
            rel_entry = rel_dir / entry.name if rel_dir != Path(".") else Path(entry.name)
            rel_posix = rel_entry.as_posix()

            try:
                is_sym = entry.is_symlink()
            except OSError as exc:
                raise LockfileError(f"Failed to stat `{entry_path}`: {exc}") from exc

            if is_sym:
                chk = check_contained_symlink(entry_path, skill_real, parent_rel=rel_dir)
                symlinks[rel_posix] = chk.raw_target
                if not chk.contained:
                    symlink_escapes.append((rel_posix, chk.raw_target, chk.reason))
                continue

            try:
                st = entry.stat(follow_symlinks=False)
            except OSError as exc:
                raise LockfileError(f"Failed to stat `{entry_path}`: {exc}") from exc

            mode = stat.S_IMODE(st.st_mode)
            if stat.S_ISDIR(st.st_mode):
                if os.name == "posix" and (mode & _POSIX_WRITE_BITS):
                    writable_paths.append(rel_posix)
                stack.append((entry_path, rel_entry))
            elif stat.S_ISREG(st.st_mode):
                if os.name == "posix":
                    if mode & _POSIX_WRITE_BITS:
                        writable_paths.append(rel_posix)
                elif mode & stat.S_IWRITE:
                    writable_paths.append(rel_posix)
                try:
                    file_hashes[rel_posix] = compute_file_sha256(entry_path)
                except OSError as exc:
                    raise LockfileError(f"Failed to hash `{entry_path}`: {exc}") from exc
            else:
                special_files.append(rel_posix)

    sorted_hashes = {k: file_hashes[k] for k in sorted(file_hashes)}
    sorted_symlinks = {k: symlinks[k] for k in sorted(symlinks)}
    return {
        "file_hashes": sorted_hashes,
        "symlinks": sorted_symlinks,
        "symlink_escapes": symlink_escapes,
        "special_files": sorted(special_files),
        "writable_paths": sorted(writable_paths),
        "merkle_root": compute_merkle_root(sorted_hashes, sorted_symlinks),
    }


def _extract_capabilities_summary(scan_report: Optional[dict[str, Any]]) -> Optional[dict[str, Any]]:
    if not isinstance(scan_report, dict):
        return None
    perms = scan_report.get("permissions")
    if not isinstance(perms, dict):
        return None
    summary: dict[str, Any] = {
        "grade": scan_report.get("grade"),
        "has_scripts": bool(perms.get("has_scripts", False)),
        "script_types": list(perms.get("script_types") or []),
        "external_domains_count": int(perms.get("external_domains_count", 0)),
        "external_domains_sample": list(perms.get("external_domains_sample") or [])[:10],
        "reads_credentials": bool(perms.get("reads_credentials", False)),
        "modifies_persistence_or_agents": bool(perms.get("modifies_persistence_or_agents", False)),
        "remote_install_or_binary": bool(perms.get("remote_install_or_binary", False)),
        "dynamic_code_or_shell": bool(perms.get("dynamic_code_or_shell", False)),
        "telemetry_or_fingerprinting": bool(perms.get("telemetry_or_fingerprinting", False)),
    }
    cap_graph = scan_report.get("capability_graph")
    if isinstance(cap_graph, dict):
        summary["capability_graph"] = cap_graph
    return summary


def build_lockfile_entry(
    skill_dir: Path,
    *,
    source: str,
    commit_sha: Optional[str],
    read_only: bool,
    scan_report: Optional[dict[str, Any]] = None,
    installed_at: Optional[str] = None,
) -> dict[str, Any]:
    """Build a schema-v1 lockfile entry for an installed skill directory."""
    info = inspect_installed_skill_tree(skill_dir)
    if info["symlink_escapes"]:
        rel, raw, reason = info["symlink_escapes"][0]
        raise LockfileError(f"Refusing to record escaping symlink `{rel} -> {raw}` ({reason}) in lockfile.")
    if info["special_files"]:
        raise LockfileError(f"Refusing to record special file `{info['special_files'][0]}` in lockfile.")

    entry: dict[str, Any] = {
        "source": source,
        "commit_sha": commit_sha,
        "installed_at": installed_at or _utc_now_iso(),
        "merkle_root": info["merkle_root"],
        "file_count": len(info["file_hashes"]),
        "file_hashes": info["file_hashes"],
        "read_only": bool(read_only),
    }
    if info["symlinks"]:
        entry["symlinks"] = info["symlinks"]
    caps = _extract_capabilities_summary(scan_report)
    if caps is not None:
        entry["capabilities"] = caps
    return entry


def load_lockfile(lock_path: Path) -> dict[str, Any]:
    """Read and validate `.skillvet-lock.json`, failing closed on symlink or malformed JSON/schema."""
    if lock_path.is_symlink():
        raise LockfileError(f"Refusing symlink lockfile: {lock_path}")
    if not lock_path.is_file():
        raise LockfileError(f"Lockfile not found: {lock_path}")
    try:
        raw = lock_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise LockfileError(f"Failed to read lockfile `{lock_path}`: {exc}") from exc
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise LockfileError(f"Invalid JSON in lockfile `{lock_path}`: {exc}") from exc

    if not isinstance(data, dict):
        raise LockfileError(f"Invalid lockfile `{lock_path}`: top-level value must be a JSON object.")
    schema_ver = data.get("schema_version")
    if schema_ver != LOCKFILE_SCHEMA_VERSION:
        raise LockfileError(
            f"Unsupported lockfile schema_version `{schema_ver}` in `{lock_path}` (expected {LOCKFILE_SCHEMA_VERSION})."
        )
    skills = data.get("skills")
    if not isinstance(skills, dict):
        raise LockfileError(f"Invalid lockfile `{lock_path}`: `skills` must be a JSON object.")
    for key, entry in skills.items():
        if not isinstance(key, str):
            raise LockfileError(f"Invalid non-string skill key in `{lock_path}`.")
        _validate_skill_key(key)
        if not isinstance(entry, dict):
            raise LockfileError(f"Invalid entry for skill `{key}` in `{lock_path}`: must be an object.")
        if not isinstance(entry.get("merkle_root"), str) or not entry.get("merkle_root"):
            raise LockfileError(f"Invalid or missing `merkle_root` for skill `{key}` in `{lock_path}`.")
        fh = entry.get("file_hashes")
        if not isinstance(fh, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in fh.items()):
            raise LockfileError(f"Invalid `file_hashes` for skill `{key}` in `{lock_path}`.")
        syms = entry.get("symlinks")
        if syms is not None:
            if not isinstance(syms, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in syms.items()):
                raise LockfileError(f"Invalid `symlinks` for skill `{key}` in `{lock_path}`.")
    return data


def save_lockfile(dest_root: Path, data: dict[str, Any]) -> Path:
    """Atomically write `.skillvet-lock.json` inside `dest_root` via temp file + `os.replace`."""
    dest_root.mkdir(parents=True, exist_ok=True)
    lock_path = dest_root / LOCKFILE_NAME
    if lock_path.is_symlink():
        raise LockfileError(f"Refusing to overwrite symlink lockfile: {lock_path}")

    ordered_skills = {k: data["skills"][k] for k in sorted(data.get("skills", {}))}
    payload = {
        "schema_version": LOCKFILE_SCHEMA_VERSION,
        "skillvet_version": data.get("skillvet_version") or __version__,
        "updated_at": data.get("updated_at") or _utc_now_iso(),
        "skills": ordered_skills,
    }
    serialized = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"

    fd, tmp_name = tempfile.mkstemp(prefix=".skillvet-lock.", suffix=".tmp", dir=str(dest_root))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(serialized)
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
        if os.name == "posix":
            try:
                os.chmod(tmp_path, 0o644)
            except OSError:
                pass
        os.replace(tmp_path, lock_path)
    except BaseException:
        try:
            tmp_path.unlink()
        except OSError:
            pass
        raise
    return lock_path


def update_lockfile(dest_root: Path, skill_entries: dict[str, dict[str, Any]]) -> Path:
    """Create or update `.skillvet-lock.json` in `dest_root` with `skill_entries`."""
    lock_path = dest_root / LOCKFILE_NAME
    if lock_path.exists() or lock_path.is_symlink():
        data = load_lockfile(lock_path)
    else:
        data = {
            "schema_version": LOCKFILE_SCHEMA_VERSION,
            "skillvet_version": __version__,
            "updated_at": _utc_now_iso(),
            "skills": {},
        }
    for name, entry in skill_entries.items():
        _validate_skill_key(name)
        data["skills"][name] = entry
    data["skillvet_version"] = __version__
    data["updated_at"] = _utc_now_iso()
    return save_lockfile(dest_root, data)


def _issue(code: str, severity: str, path: str, detail: str) -> dict[str, str]:
    return {
        "code": code,
        "severity": severity,
        "path": path,
        "detail": detail,
    }


def verify_lockfile(
    target_dir: Path,
    *,
    skill_name: Optional[str] = None,
) -> dict[str, Any]:
    """Verify installed skills against `.skillvet-lock.json` for tampering and permission drift.

    Supports both:
      - `target_dir` being an installation root containing `.skillvet-lock.json`
      - `target_dir` being a single installed skill directory whose parent holds `.skillvet-lock.json`
    """
    raw_input = target_dir.expanduser()
    # Use abspath (not resolve) so `.` / `..` get concrete parent/name segments while preserving
    # any final symlink component for fail-closed symlink detection.
    abs_input = Path(os.path.abspath(str(raw_input)))
    selected_skill = skill_name
    install_root = abs_input
    lock_path = abs_input / LOCKFILE_NAME

    if abs_input.is_symlink():
        parent_lock = abs_input.parent / LOCKFILE_NAME if abs_input.parent != abs_input else None
        if (
            selected_skill is None
            and parent_lock is not None
            and abs_input.name
            and (parent_lock.exists() or parent_lock.is_symlink())
        ):
            install_root = abs_input.parent
            lock_path = parent_lock
            selected_skill = abs_input.name
        else:
            return {
                "ok": False,
                "status": "invalid_lockfile",
                "target_dir": str(abs_input),
                "lockfile": str(lock_path),
                "skills_checked": 0,
                "skills_ok": 0,
                "skills_failed": 0,
                "skills": [],
                "issues": [
                    _issue(
                        "TARGET_DIR_SYMLINK",
                        "CRITICAL",
                        abs_input.name or str(abs_input),
                        f"Verification target `{abs_input}` is a symlink.",
                    )
                ],
            }
    elif not lock_path.exists() and not lock_path.is_symlink():
        parent_lock = abs_input.parent / LOCKFILE_NAME if abs_input.parent != abs_input else None
        if (
            selected_skill is None
            and parent_lock is not None
            and abs_input.name
            and (parent_lock.exists() or parent_lock.is_symlink())
        ):
            install_root = abs_input.parent
            lock_path = parent_lock
            selected_skill = abs_input.name

    base_report: dict[str, Any] = {
        "ok": False,
        "status": "missing_lockfile",
        "target_dir": str(install_root),
        "lockfile": str(lock_path),
        "skills_checked": 0,
        "skills_ok": 0,
        "skills_failed": 0,
        "skills": [],
        "issues": [],
    }

    if lock_path.is_symlink():
        base_report["status"] = "invalid_lockfile"
        base_report["issues"].append(
            _issue("LOCKFILE_SYMLINK", "CRITICAL", LOCKFILE_NAME, f"Lockfile `{lock_path}` is a symlink.")
        )
        return base_report

    if not lock_path.exists():
        base_report["status"] = "missing_lockfile"
        base_report["issues"].append(
            _issue("LOCKFILE_MISSING", "HIGH", LOCKFILE_NAME, f"No {LOCKFILE_NAME} found in `{install_root}`.")
        )
        return base_report

    try:
        data = load_lockfile(lock_path)
    except LockfileError as exc:
        base_report["status"] = "invalid_lockfile"
        base_report["issues"].append(
            _issue("LOCKFILE_INVALID", "CRITICAL", LOCKFILE_NAME, str(exc))
        )
        return base_report

    skills_map: dict[str, dict[str, Any]] = data["skills"]
    if selected_skill is not None:
        if selected_skill not in skills_map:
            base_report["status"] = "tampered"
            base_report["issues"].append(
                _issue(
                    "SKILL_NOT_IN_LOCKFILE",
                    "HIGH",
                    selected_skill,
                    f"Skill `{selected_skill}` is not registered in `{lock_path}`.",
                )
            )
            return base_report
        target_skills = [(selected_skill, skills_map[selected_skill])]
    else:
        target_skills = sorted(skills_map.items())

    install_root_real = install_root.resolve()
    skill_reports: list[dict[str, Any]] = []
    any_tampered = False
    any_drifted = False

    for name, entry in target_skills:
        skill_path = install_root / name
        expected_hashes: dict[str, str] = dict(entry.get("file_hashes") or {})
        expected_symlinks: dict[str, str] = dict(entry.get("symlinks") or {})
        expected_merkle: str = str(entry.get("merkle_root") or "")
        expected_read_only: bool = bool(entry.get("read_only", False))
        issues: list[dict[str, str]] = []
        skill_tampered = False
        skill_drifted = False
        actual_merkle: Optional[str] = None
        files_checked = 0

        # Check lockfile self-consistency (detect manual edits to file_hashes without updating merkle_root)
        expected_computed = compute_merkle_root(expected_hashes, expected_symlinks)
        if expected_computed != expected_merkle:
            skill_tampered = True
            issues.append(
                _issue(
                    "MERKLE_ROOT_MISMATCH",
                    "CRITICAL",
                    name,
                    f"Lockfile `merkle_root` ({expected_merkle[:16]}...) does not match recorded `file_hashes` ({expected_computed[:16]}...).",
                )
            )

        if skill_path.is_symlink():
            skill_tampered = True
            issues.append(
                _issue("SKILL_DIR_SYMLINK", "CRITICAL", name, f"Installed skill directory `{skill_path}` was replaced by a symlink.")
            )
        elif not skill_path.exists():
            skill_tampered = True
            issues.append(
                _issue("MISSING_SKILL_DIR", "CRITICAL", name, f"Tracked skill directory `{skill_path}` is missing.")
            )
        elif not skill_path.is_dir():
            skill_tampered = True
            issues.append(
                _issue("SKILL_DIR_NOT_DIR", "CRITICAL", name, f"Tracked skill path `{skill_path}` is no longer a directory.")
            )
        else:
            # Verify strict direct-child containment
            try:
                sr = skill_path.resolve()
                if sr == install_root_real or sr.parent != install_root_real:
                    skill_tampered = True
                    issues.append(
                        _issue("SKILL_DIR_ESCAPE", "CRITICAL", name, f"Skill path `{skill_path}` resolves outside `{install_root_real}`.")
                    )
            except OSError as exc:
                skill_tampered = True
                issues.append(_issue("SKILL_DIR_ERROR", "HIGH", name, str(exc)))

            if not skill_tampered or expected_computed != expected_merkle:
                try:
                    actual = inspect_installed_skill_tree(skill_path)
                except LockfileError as exc:
                    skill_tampered = True
                    issues.append(_issue("SKILL_READ_ERROR", "HIGH", name, str(exc)))
                else:
                    actual_hashes: dict[str, str] = actual["file_hashes"]
                    actual_symlinks: dict[str, str] = actual["symlinks"]
                    actual_merkle = actual["merkle_root"]
                    files_checked = len(actual_hashes)

                    for rel_sym, raw_target, reason in actual["symlink_escapes"]:
                        skill_tampered = True
                        issues.append(
                            _issue(
                                "SYMLINK_ESCAPE",
                                "CRITICAL",
                                f"{name}/{rel_sym}",
                                f"Escaping symlink detected ({reason}): `{rel_sym}` -> `{raw_target}`.",
                            )
                        )

                    for rel_spec in actual["special_files"]:
                        skill_tampered = True
                        issues.append(
                            _issue(
                                "SPECIAL_FILE",
                                "CRITICAL",
                                f"{name}/{rel_spec}",
                                f"Unexpected non-regular special file detected: `{rel_spec}`.",
                            )
                        )

                    for rel_path, exp_sha in sorted(expected_hashes.items()):
                        if rel_path not in actual_hashes:
                            skill_tampered = True
                            issues.append(
                                _issue(
                                    "MISSING_FILE",
                                    "CRITICAL",
                                    f"{name}/{rel_path}",
                                    f"Tracked file missing: `{rel_path}`.",
                                )
                            )
                        elif actual_hashes[rel_path] != exp_sha:
                            skill_tampered = True
                            issues.append(
                                _issue(
                                    "MODIFIED_FILE",
                                    "CRITICAL",
                                    f"{name}/{rel_path}",
                                    f"SHA-256 mismatch on `{rel_path}` (expected {exp_sha[:16]}..., got {actual_hashes[rel_path][:16]}...).",
                                )
                            )

                    for rel_path in sorted(actual_hashes):
                        if rel_path not in expected_hashes:
                            skill_tampered = True
                            issues.append(
                                _issue(
                                    "UNEXPECTED_FILE",
                                    "CRITICAL",
                                    f"{name}/{rel_path}",
                                    f"Unexpected untracked/injected file detected: `{rel_path}`.",
                                )
                            )

                    for rel_sym, exp_target in sorted(expected_symlinks.items()):
                        if rel_sym not in actual_symlinks:
                            skill_tampered = True
                            issues.append(
                                _issue(
                                    "MISSING_SYMLINK",
                                    "CRITICAL",
                                    f"{name}/{rel_sym}",
                                    f"Tracked symlink missing: `{rel_sym}`.",
                                )
                            )
                        elif actual_symlinks[rel_sym] != exp_target:
                            skill_tampered = True
                            issues.append(
                                _issue(
                                    "MODIFIED_SYMLINK",
                                    "CRITICAL",
                                    f"{name}/{rel_sym}",
                                    f"Symlink target changed on `{rel_sym}` (expected `{exp_target}`, got `{actual_symlinks[rel_sym]}`).",
                                )
                            )

                    for rel_sym in sorted(actual_symlinks):
                        if rel_sym not in expected_symlinks:
                            skill_tampered = True
                            issues.append(
                                _issue(
                                    "UNEXPECTED_SYMLINK",
                                    "CRITICAL",
                                    f"{name}/{rel_sym}",
                                    f"Unexpected symlink injected: `{rel_sym}` -> `{actual_symlinks[rel_sym]}`.",
                                )
                            )

                    if actual_merkle != expected_merkle and not any(
                        i["code"] == "MERKLE_ROOT_MISMATCH" for i in issues
                    ):
                        skill_tampered = True
                        issues.append(
                            _issue(
                                "MERKLE_ROOT_MISMATCH",
                                "CRITICAL",
                                name,
                                f"Merkle root mismatch (expected {expected_merkle[:16]}..., got {actual_merkle[:16]}...).",
                            )
                        )

                    if expected_read_only and actual["writable_paths"]:
                        skill_drifted = True
                        for rel_w in actual["writable_paths"]:
                            disp = name if rel_w == "." else f"{name}/{rel_w}"
                            issues.append(
                                _issue(
                                    "WRITABLE_DRIFT",
                                    "HIGH",
                                    disp,
                                    f"Writable permission drift on read-only protected path `{disp}`.",
                                )
                            )

        skill_ok = not skill_tampered and not skill_drifted
        if skill_tampered:
            any_tampered = True
            skill_status = "missing" if not skill_path.exists() and not skill_path.is_symlink() else "tampered"
        elif skill_drifted:
            any_drifted = True
            skill_status = "drifted"
        else:
            skill_status = "ok"

        skill_reports.append({
            "name": name,
            "path": str(skill_path),
            "ok": skill_ok,
            "status": skill_status,
            "source": entry.get("source"),
            "commit_sha": entry.get("commit_sha"),
            "read_only": expected_read_only,
            "expected_merkle_root": expected_merkle,
            "actual_merkle_root": actual_merkle,
            "files_checked": files_checked,
            "issues": issues,
        })

    skills_ok = sum(1 for s in skill_reports if s["ok"])
    skills_failed = len(skill_reports) - skills_ok
    overall_ok = (skills_failed == 0) and not base_report["issues"]
    if overall_ok:
        overall_status = "ok"
    elif any_tampered:
        overall_status = "tampered"
    else:
        overall_status = "drifted"

    base_report["ok"] = overall_ok
    base_report["status"] = overall_status
    base_report["skills_checked"] = len(skill_reports)
    base_report["skills_ok"] = skills_ok
    base_report["skills_failed"] = skills_failed
    base_report["skills"] = skill_reports
    return base_report


def render_verify_text(report: dict[str, Any]) -> str:
    """Format a `verify_lockfile` report into a concise human-readable summary."""
    status = report.get("status", "unknown").upper()
    lines = [
        f"skillvet verify [{status}] | lockfile: {report.get('lockfile', '')} "
        f"| skills: {report.get('skills_ok', 0)}/{report.get('skills_checked', 0)} clean"
    ]
    for iss in report.get("issues") or []:
        lines.append(f"  - [{iss['severity']}] {iss['code']} {iss['path']} :: {iss['detail']}")
    for sk in report.get("skills") or []:
        badge = "OK" if sk["ok"] else sk["status"].upper()
        ro_tag = "ro" if sk.get("read_only") else "rw"
        sha_tag = f" commit:{sk['commit_sha'][:10]}" if sk.get("commit_sha") else ""
        lines.append(
            f"  {badge:8s} | {sk['name']} ({sk['files_checked']} files, {ro_tag}{sha_tag})"
        )
        for iss in sk.get("issues") or []:
            lines.append(f"      - [{iss['severity']}] {iss['code']} {iss['path']} :: {iss['detail']}")
    return "\n".join(lines)
