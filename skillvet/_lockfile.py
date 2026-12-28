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
import re
import shutil
import stat
import sys
import tempfile
from typing import Any, Iterable, Optional, Sequence

from . import __version__
from ._fs_boundary import check_contained_symlink

LOCKFILE_NAME = ".skillvet-lock.json"
LOCKFILE_SCHEMA_VERSION = 1

_POSIX_WRITE_BITS = stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH
_HASH_CHUNK_BYTES = 65536
_MAX_HOST_HOOK_FILE_BYTES = 2 * 1024 * 1024
_MAX_HOOK_JSON_DEPTH = 48
_MAX_HOOK_JSON_NODES = 10000
_MAX_DYNAMIC_HOOK_FILES = 128

_HOME_STATIC_HOOK_SPECS: tuple[tuple[tuple[str, ...], bool], ...] = (
    ((".claude", "settings.json"), True),
    ((".claude", "settings.local.json"), True),
    ((".claude", "hooks.json"), False),
    ((".cursor", "hooks.json"), False),
    ((".codex", "hooks.json"), False),
    ((".windsurf", "hooks.json"), False),
    ((".codeium", "windsurf", "hooks.json"), False),
    ((".agents", "hooks.json"), False),
    ((".gemini", "settings.json"), True),
    ((".gemini", "config", "config.json"), True),
    ((".gemini", "config", "plugins", "skillvet-guard", "plugin.json"), False),
    ((".gemini", "config", "plugins", "skillvet-guard", "hooks", "hooks.json"), False),
    ((".gemini", "config", "plugins", "session-guard", "plugin.json"), False),
    ((".gemini", "config", "plugins", "session-guard", "hooks", "hooks.json"), False),
)

_HOME_DYNAMIC_HOOK_SUBDIRS: tuple[tuple[str, ...], ...] = (
    (".claude", "hooks"),
    (".cursor", "hooks"),
    (".codex", "hooks"),
    (".windsurf", "hooks"),
    (".agents", "hooks"),
)

_PROJECT_STATIC_HOOK_SPECS: tuple[tuple[tuple[str, ...], bool], ...] = (
    ((".claude", "settings.json"), True),
    ((".claude", "settings.local.json"), True),
    ((".claude", "hooks.json"), False),
    ((".cursor", "hooks.json"), False),
    ((".codex", "hooks.json"), False),
    ((".windsurf", "hooks.json"), False),
    ((".agents", "hooks.json"), False),
    ((".gemini", "settings.json"), True),
)

_PROJECT_DYNAMIC_HOOK_SUBDIRS: tuple[tuple[str, ...], ...] = (
    (".github", "hooks"),
    (".claude", "hooks"),
    (".cursor", "hooks"),
    (".codex", "hooks"),
    (".windsurf", "hooks"),
    (".agents", "hooks"),
)

_PROJECT_SKILL_PARENT_DOTDIRS = frozenset({
    ".agents",
    ".claude",
    ".codex",
    ".cursor",
    ".windsurf",
})

_HOOK_CONTROL_KEYS = (
    "disableAllHooks",
    "allowManagedHooksOnly",
    "enabledPlugins",
    "disabledPlugins",
    "plugins",
    "statusLine",
)

_HOOK_META_KEYS = frozenset({
    "$schema",
    "version",
    "schema_version",
    "name",
    "description",
    "author",
    "license",
    "matcher",
    "type",
    "timeout",
    "timeout_sec",
    "timeoutMs",
    "async",
    "enabled",
    "disabled",
    "cwd",
    "workingDirectory",
    "env",
})

_HOOK_COMMAND_KEYS = ("command", "cmd", "script", "bash", "powershell", "url")

_HOOK_SECRET_SCRUB_PATTERNS = (
    (re.compile(r'([A-Za-z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|AUTH|CRED)[A-Za-z0-9_]*=)"(?:\\.|[^"\\\n])*"', re.I), r'\1"<REDACTED>"'),
    (re.compile(r"([A-Za-z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|AUTH|CRED)[A-Za-z0-9_]*=)'[^'\n]*'", re.I), r"\1'<REDACTED>'"),
    (re.compile(r"([A-Za-z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|AUTH|CRED)[A-Za-z0-9_]*=)(?!\"<REDACTED>\"|'<REDACTED>')(\S+)", re.I), r"\1<REDACTED>"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "<REDACTED_GH_TOKEN>"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}\b"), "<REDACTED_GH_TOKEN>"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"), "<REDACTED_API_KEY>"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "<REDACTED_AWS_KEY>"),
    (re.compile(r"(https?://)[^/\s@?#'\"]+@", re.I), r"\1<REDACTED>@"),
    (re.compile(r"(Bearer\s+)(?!<REDACTED)[A-Za-z0-9._~+/=-]{8,}", re.I), r"\1<REDACTED>"),
)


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


def normalize_domain(raw: Any) -> Optional[str]:
    """Normalize an external domain string for deterministic pinning and diffing."""
    if not isinstance(raw, str):
        return None
    dom = raw.strip().lower().rstrip(".")
    if not dom:
        return None
    if any(ord(ch) <= 32 or ord(ch) == 127 for ch in dom):
        return None
    if any(ch in dom for ch in ("/", "\\", "@", "#", "?", "'", '"')):
        return None
    return dom


def _normalize_domain_list(domains: Optional[Iterable[Any]]) -> list[str]:
    if not domains:
        return []
    out: set[str] = set()
    for item in domains:
        norm = normalize_domain(item)
        if norm:
            out.add(norm)
    return sorted(out)


def extract_report_domains(scan_report: Optional[dict[str, Any]]) -> list[str]:
    """Extract the complete normalized external domain list from a scan report."""
    if not isinstance(scan_report, dict):
        return []
    perms = scan_report.get("permissions")
    if not isinstance(perms, dict):
        return []
    raw_domains = perms.get("external_domains")
    if not isinstance(raw_domains, list):
        raw_domains = perms.get("external_domains_sample")
    if not isinstance(raw_domains, list):
        return []
    return _normalize_domain_list(raw_domains)


def get_entry_approved_domains(entry: dict[str, Any]) -> tuple[list[str], bool]:
    """Return `(domains, is_complete)` for an installed lockfile entry.

    Prefers explicit `approved_domains` (written by v0.5.3+); falls back gracefully
    to `capabilities.external_domains` or legacy `capabilities.external_domains_sample`.
    """
    if isinstance(entry.get("approved_domains"), list):
        return _normalize_domain_list(entry["approved_domains"]), True
    caps = entry.get("capabilities")
    if isinstance(caps, dict):
        if isinstance(caps.get("external_domains"), list):
            return _normalize_domain_list(caps["external_domains"]), True
        sample = caps.get("external_domains_sample")
        if isinstance(sample, list):
            norm = _normalize_domain_list(sample)
            total_count = int(caps.get("external_domains_count") or 0)
            return norm, len(norm) >= total_count
    return [], False


def diff_approved_domains(
    previous_domains: Iterable[Any],
    new_domains: Iterable[Any],
) -> dict[str, Any]:
    """Compute set difference between previously approved domains and a candidate version's domains."""
    prev_set = set(_normalize_domain_list(previous_domains))
    new_set = set(_normalize_domain_list(new_domains))
    added = sorted(new_set - prev_set)
    removed = sorted(prev_set - new_set)
    unchanged = sorted(prev_set & new_set)
    return {
        "previous": sorted(prev_set),
        "current": sorted(new_set),
        "added": added,
        "removed": removed,
        "unchanged": unchanged,
        "has_new_domains": bool(added),
    }


def _scrub_hook_command(cmd: str) -> str:
    cleaned = " ".join(cmd.strip().split())
    for pat, repl in _HOOK_SECRET_SCRUB_PATTERNS:
        cleaned = pat.sub(repl, cleaned)
    if len(cleaned) > 200:
        cleaned = cleaned[:197] + "..."
    return cleaned


def _canonical_json_sha256(obj: Any) -> str:
    serialized = json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def _extract_hook_entries_from_node(
    root_obj: Any,
    *,
    default_event: str = "<hook>",
    default_matcher: str = "",
) -> list[dict[str, str]]:
    """Iteratively extract hook command entries from nested Claude/Cursor/Codex/Windsurf/Antigravity JSON."""
    entries: list[dict[str, str]] = []
    seen: set[tuple[str, str, str]] = set()
    # Stack items: (node, event_name, matcher, depth)
    stack: list[tuple[Any, str, str, int]] = [(root_obj, default_event, default_matcher, 0)]
    nodes_visited = 0

    while stack and nodes_visited < _MAX_HOOK_JSON_NODES:
        node, ev, matcher, depth = stack.pop()
        nodes_visited += 1
        if depth > _MAX_HOOK_JSON_DEPTH:
            continue

        if isinstance(node, list):
            for item in reversed(node):
                if isinstance(item, str) and item.strip():
                    raw_cmd = item.strip()
                    cmd_sha = hashlib.sha256(raw_cmd.encode("utf-8")).hexdigest()
                    key = (ev, matcher, cmd_sha)
                    if key not in seen:
                        seen.add(key)
                        entries.append({
                            "event": ev,
                            "matcher": matcher,
                            "command": _scrub_hook_command(raw_cmd),
                            "command_sha256": cmd_sha,
                        })
                elif isinstance(item, (dict, list)):
                    stack.append((item, ev, matcher, depth + 1))
        elif isinstance(node, dict):
            local_matcher = matcher
            if isinstance(node.get("matcher"), str) and node["matcher"].strip():
                local_matcher = node["matcher"].strip()[:120]
            local_ev = ev
            for ev_key in ("event", "hook_event_name", "hookEventName", "trigger"):
                val = node.get(ev_key)
                if isinstance(val, str) and val.strip():
                    local_ev = val.strip()[:80]
                    break

            for cmd_key in _HOOK_COMMAND_KEYS:
                val = node.get(cmd_key)
                if isinstance(val, str) and val.strip():
                    raw_cmd = val.strip()
                    args_val = node.get("args")
                    if isinstance(args_val, list) and all(isinstance(a, str) for a in args_val):
                        raw_cmd = f"{raw_cmd} {' '.join(args_val)}".strip()
                    cmd_sha = hashlib.sha256(raw_cmd.encode("utf-8")).hexdigest()
                    key = (local_ev, local_matcher, cmd_sha)
                    if key not in seen:
                        seen.add(key)
                        entries.append({
                            "event": local_ev,
                            "matcher": local_matcher,
                            "command": _scrub_hook_command(raw_cmd),
                            "command_sha256": cmd_sha,
                        })

            for k, v in reversed(list(node.items())):
                if k in _HOOK_META_KEYS or k in _HOOK_COMMAND_KEYS or k == "args":
                    continue
                if not isinstance(v, (dict, list)):
                    continue
                if k == "hooks":
                    next_ev = local_ev
                elif local_ev == "<hook>":
                    next_ev = str(k)[:80]
                else:
                    next_ev = local_ev
                stack.append((v, next_ev, local_matcher, depth + 1))

    entries.sort(key=lambda e: (e["event"], e["matcher"], e["command_sha256"]))
    return entries


def _extract_hook_semantics(data: Any, *, mixed_config: bool) -> tuple[list[dict[str, str]], dict[str, Any]]:
    """Extract scrubbed hook command summaries and security-relevant control hashes."""
    if not isinstance(data, dict):
        if isinstance(data, list) and not mixed_config:
            return _extract_hook_entries_from_node(data), {"raw_sha256": _canonical_json_sha256(data)}
        return [], {}

    controls: dict[str, Any] = {}
    entries: list[dict[str, str]] = []

    if "hooks" in data:
        controls["hooks_raw_sha256"] = _canonical_json_sha256(data["hooks"])
        entries.extend(_extract_hook_entries_from_node(data["hooks"]))
    elif not mixed_config:
        entries.extend(_extract_hook_entries_from_node(data))

    if "statusLine" in data:
        controls["statusLine_sha256"] = _canonical_json_sha256(data["statusLine"])
        sl_entries = _extract_hook_entries_from_node(data["statusLine"], default_event="statusLine")
        entries.extend(sl_entries)

    for ctrl_key in _HOOK_CONTROL_KEYS:
        if ctrl_key == "statusLine" or ctrl_key not in data:
            continue
        val = data[ctrl_key]
        if isinstance(val, (bool, int, str)) or val is None:
            controls[ctrl_key] = val
        else:
            controls[f"{ctrl_key}_sha256"] = _canonical_json_sha256(val)

    dedup: dict[tuple[str, str, str], dict[str, str]] = {}
    for item in entries:
        dedup[(item["event"], item["matcher"], item["command_sha256"])] = item
    sorted_entries = [dedup[k] for k in sorted(dedup)]
    return sorted_entries, controls


def _detect_project_root_for_dest(dest_root_real: Path, home_real: Path) -> Optional[Path]:
    """Infer enclosing project root when `dest_root` is a project-local agent skills directory."""
    if dest_root_real.name != "skills":
        return None
    parent = dest_root_real.parent
    if parent.name in _PROJECT_SKILL_PARENT_DOTDIRS:
        candidate = parent.parent
        if candidate != home_real and candidate != parent:
            return candidate
    if parent.name == "config" and parent.parent.name == ".gemini":
        candidate = parent.parent.parent
        if candidate != home_real and candidate != parent.parent:
            return candidate
    return None


def _is_within_dir(path: Path, ancestor: Path) -> bool:
    try:
        path.relative_to(ancestor)
        return True
    except ValueError:
        return False


def _is_within_system_temp_dir(path: Path, home_real: Path) -> bool:
    """Return True when `path` is inside a system temp dir nested strictly beneath `home_real`."""
    try:
        temp_real = Path(tempfile.gettempdir()).resolve()
    except OSError:
        return False
    if temp_real == home_real or not _is_within_dir(temp_real, home_real):
        return False
    return _is_within_dir(path, temp_real)


def _scan_dir_json_files(dir_path: Path, *, limit: int) -> list[Path]:
    """Non-recursively list `*.json` entries in `dir_path` without following symlinks."""
    if not dir_path.exists() or dir_path.is_symlink() or not dir_path.is_dir():
        return []
    found: list[Path] = []
    try:
        with os.scandir(dir_path) as it:
            entries = sorted(it, key=lambda e: e.name)
    except OSError:
        return []
    for entry in entries:
        if len(found) >= limit:
            break
        if entry.name.lower().endswith(".json"):
            found.append(Path(entry.path))
    return found


def _discover_dynamic_hook_paths(
    *,
    home_real: Optional[Path],
    project_root: Optional[Path],
) -> list[tuple[str, Path, str, bool]]:
    """Discover dynamic hook JSON files under watched plugin/hooks directories.

    Returns tuples of `(display_key, full_path, scope, mixed_config)`.
    """
    results: list[tuple[str, Path, str, bool]] = []
    seen_keys: set[str] = set()

    def _add(display_key: str, full_path: Path, scope: str, mixed_config: bool) -> None:
        if display_key in seen_keys or len(results) >= _MAX_DYNAMIC_HOOK_FILES:
            return
        seen_keys.add(display_key)
        results.append((display_key, full_path, scope, mixed_config))

    if home_real is not None:
        for parts in _HOME_DYNAMIC_HOOK_SUBDIRS:
            sub = home_real.joinpath(*parts)
            for fp in _scan_dir_json_files(sub, limit=_MAX_DYNAMIC_HOOK_FILES - len(results)):
                rel = Path(*parts, fp.name).as_posix()
                _add(f"~/{rel}", fp, "home", False)

        plugins_dir = home_real / ".gemini" / "config" / "plugins"
        if plugins_dir.exists() and not plugins_dir.is_symlink() and plugins_dir.is_dir():
            try:
                with os.scandir(plugins_dir) as it:
                    p_entries = sorted(it, key=lambda e: e.name)
            except OSError:
                p_entries = []
            for p_entry in p_entries:
                if len(results) >= _MAX_DYNAMIC_HOOK_FILES:
                    break
                if p_entry.is_symlink():
                    continue
                try:
                    if not p_entry.is_dir(follow_symlinks=False):
                        continue
                except OSError:
                    continue
                p_dir = Path(p_entry.path)
                p_json = p_dir / "plugin.json"
                if p_json.exists() or p_json.is_symlink():
                    _add(f"~/.gemini/config/plugins/{p_entry.name}/plugin.json", p_json, "home", False)
                p_hooks = p_dir / "hooks"
                for fp in _scan_dir_json_files(p_hooks, limit=_MAX_DYNAMIC_HOOK_FILES - len(results)):
                    _add(
                        f"~/.gemini/config/plugins/{p_entry.name}/hooks/{fp.name}",
                        fp,
                        "home",
                        False,
                    )

    if project_root is not None:
        for parts in _PROJECT_DYNAMIC_HOOK_SUBDIRS:
            sub = project_root.joinpath(*parts)
            for fp in _scan_dir_json_files(sub, limit=_MAX_DYNAMIC_HOOK_FILES - len(results)):
                rel = Path(*parts, fp.name).as_posix()
                _add(f"<project>/{rel}", fp, "project", False)

    return results


def _inspect_single_host_hook_file(
    path: Path,
    *,
    scope: str,
    mixed_config: bool,
) -> dict[str, Any]:
    """Fail-closed inspection of one host hook configuration file without exposing secrets."""
    base: dict[str, Any] = {
        "path": str(path),
        "scope": scope,
        "mixed_config": bool(mixed_config),
        "exists": False,
        "is_symlink": False,
        "symlink_target": None,
        "unreadable": False,
        "unreadable_reason": None,
        "sha256": None,
        "size": None,
        "parse_error": None,
        "hook_entries": [],
        "hook_controls": {},
    }

    try:
        st = path.lstat()
    except FileNotFoundError:
        return base
    except OSError as exc:
        base["exists"] = True
        base["unreadable"] = True
        base["unreadable_reason"] = str(exc)
        return base

    base["exists"] = True
    if stat.S_ISLNK(st.st_mode):
        base["is_symlink"] = True
        try:
            base["symlink_target"] = os.readlink(path)
        except OSError:
            base["symlink_target"] = "<unreadable>"
        return base

    if not stat.S_ISREG(st.st_mode):
        base["unreadable"] = True
        base["unreadable_reason"] = "Not a regular file"
        return base

    if st.st_size > _MAX_HOST_HOOK_FILE_BYTES:
        base["size"] = st.st_size
        base["unreadable"] = True
        base["unreadable_reason"] = f"Exceeds {_MAX_HOST_HOOK_FILE_BYTES} byte safety cap"
        return base

    try:
        raw = path.read_bytes()
    except OSError as exc:
        base["unreadable"] = True
        base["unreadable_reason"] = str(exc)
        return base

    base["size"] = len(raw)
    base["sha256"] = hashlib.sha256(raw).hexdigest()

    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        base["parse_error"] = str(exc)[:160]
        return base

    hook_entries, hook_controls = _extract_hook_semantics(parsed, mixed_config=mixed_config)
    base["hook_entries"] = hook_entries
    base["hook_controls"] = hook_controls
    return base


def capture_host_hooks_snapshot(
    dest_root: Path,
    *,
    home_dir: Optional[Path] = None,
    include_home_hooks: Optional[bool] = None,
    extra_hook_paths: Optional[Sequence[Path]] = None,
) -> Optional[dict[str, Any]]:
    """Snapshot host & project agent hook files at install time for subsequent `verify` diffing.

    By default:
      - Monitors standard home-directory hook files when `dest_root` is inside `home_dir`
        (excluding the system temp directory such as Windows `%TEMP%` under `HOME`, unless
        `include_home_hooks=True` or `home_dir` is explicitly provided).
      - Monitors project-local hook files when `dest_root` is a project agent skills directory
        (e.g. `<project>/.claude/skills`).
      - Returns `None` if neither scope applies and no `extra_hook_paths` were supplied
        (preserving test isolation for arbitrary temporary directories).
    """
    dest_real = dest_root.expanduser().resolve()
    effective_home = (home_dir.expanduser() if home_dir is not None else Path.home()).resolve()

    if include_home_hooks is None:
        use_home = (home_dir is not None) or (
            _is_within_dir(dest_real, effective_home)
            and not _is_within_system_temp_dir(dest_real, effective_home)
        )
    else:
        use_home = bool(include_home_hooks)

    project_root = _detect_project_root_for_dest(dest_real, effective_home)

    if not use_home and project_root is None and not extra_hook_paths:
        return None

    files_map: dict[str, dict[str, Any]] = {}

    if use_home:
        for parts, mixed in _HOME_STATIC_HOOK_SPECS:
            key = "~/" + Path(*parts).as_posix()
            fp = effective_home.joinpath(*parts)
            files_map[key] = _inspect_single_host_hook_file(fp, scope="home", mixed_config=mixed)

    if project_root is not None:
        for parts, mixed in _PROJECT_STATIC_HOOK_SPECS:
            key = "<project>/" + Path(*parts).as_posix()
            fp = project_root.joinpath(*parts)
            files_map[key] = _inspect_single_host_hook_file(fp, scope="project", mixed_config=mixed)

    for key, fp, scope, mixed in _discover_dynamic_hook_paths(
        home_real=effective_home if use_home else None,
        project_root=project_root,
    ):
        if key not in files_map:
            files_map[key] = _inspect_single_host_hook_file(fp, scope=scope, mixed_config=mixed)

    if extra_hook_paths:
        for ep in extra_hook_paths:
            abs_ep = Path(os.path.abspath(str(ep.expanduser())))
            key = str(abs_ep)
            if key not in files_map:
                is_mixed = abs_ep.name in ("settings.json", "settings.local.json", "config.json")
                files_map[key] = _inspect_single_host_hook_file(abs_ep, scope="custom", mixed_config=is_mixed)

    ordered_files = {k: files_map[k] for k in sorted(files_map)}
    return {
        "captured_at": _utc_now_iso(),
        "home_dir": str(effective_home) if use_home else None,
        "project_root": str(project_root) if project_root is not None else None,
        "files": ordered_files,
    }


def _format_hook_entry(entry: dict[str, str]) -> str:
    ev = entry.get("event") or "<hook>"
    matcher = entry.get("matcher") or ""
    cmd = entry.get("command") or ""
    if matcher:
        return f"[{ev}:{matcher}] {cmd}"
    return f"[{ev}] {cmd}"


def _diff_hook_entries(
    expected_entries: list[dict[str, str]],
    actual_entries: list[dict[str, str]],
) -> tuple[list[dict[str, str]], list[dict[str, str]]]:
    exp_map = {
        (e.get("event", ""), e.get("matcher", ""), e.get("command_sha256", "")): e
        for e in expected_entries
        if isinstance(e, dict)
    }
    act_map = {
        (e.get("event", ""), e.get("matcher", ""), e.get("command_sha256", "")): e
        for e in actual_entries
        if isinstance(e, dict)
    }
    added = [act_map[k] for k in sorted(set(act_map) - set(exp_map))]
    removed = [exp_map[k] for k in sorted(set(exp_map) - set(act_map))]
    return added, removed


def verify_host_hooks_snapshot(
    host_hooks_data: dict[str, Any],
    *,
    strict: bool = False,
) -> dict[str, Any]:
    """Compare live host/project hook files against the install-time snapshot in `.skillvet-lock.json`."""
    expected_files: dict[str, dict[str, Any]] = dict(host_hooks_data.get("files") or {})
    home_dir_str = host_hooks_data.get("home_dir")
    project_root_str = host_hooks_data.get("project_root")
    home_real = Path(home_dir_str).resolve() if isinstance(home_dir_str, str) and home_dir_str else None
    project_root = Path(project_root_str).resolve() if isinstance(project_root_str, str) and project_root_str else None

    issues: list[dict[str, str]] = []
    advisories: list[dict[str, str]] = []
    diffs: list[dict[str, Any]] = []
    any_tampered = False
    any_drifted = False

    checked_paths: set[str] = set()

    for display_key, expected in sorted(expected_files.items()):
        raw_path = expected.get("path")
        if not isinstance(raw_path, str) or not raw_path:
            continue
        fp = Path(raw_path)
        checked_paths.add(os.path.normcase(os.path.abspath(raw_path)))
        scope = str(expected.get("scope") or "home")
        mixed_config = bool(expected.get("mixed_config", False))
        exp_exists = bool(expected.get("exists", False))
        exp_symlink = bool(expected.get("is_symlink", False))
        exp_sha = expected.get("sha256")
        exp_entries = list(expected.get("hook_entries") or [])
        exp_controls = dict(expected.get("hook_controls") or {})

        actual = _inspect_single_host_hook_file(fp, scope=scope, mixed_config=mixed_config)

        if actual["is_symlink"]:
            if not exp_symlink or actual["symlink_target"] != expected.get("symlink_target"):
                any_tampered = True
                issues.append(
                    _issue(
                        "HOST_HOOK_SYMLINK",
                        "CRITICAL",
                        display_key,
                        f"Host hook file replaced by symlink -> `{actual['symlink_target']}`.",
                    )
                )
                diffs.append({
                    "file": display_key,
                    "change": "symlink",
                    "added_hooks": [],
                    "removed_hooks": [],
                })
            continue

        if exp_symlink and not actual["is_symlink"]:
            any_tampered = True
            issues.append(
                _issue(
                    "HOST_HOOK_MODIFIED",
                    "CRITICAL",
                    display_key,
                    "Host hook entry changed from symlink to a different object.",
                )
            )
            diffs.append({"file": display_key, "change": "modified", "added_hooks": [], "removed_hooks": []})
            continue

        if not exp_exists and not actual["exists"]:
            continue

        if not exp_exists and actual["exists"]:
            any_tampered = True
            added_entries = list(actual["hook_entries"])
            preview = "; ".join(_format_hook_entry(e) for e in added_entries[:4])
            detail = f"New host hook file created after install snapshot: `{display_key}`"
            if preview:
                detail += f" (hooks: {preview})"
            elif actual["parse_error"]:
                detail += f" (invalid JSON: {actual['parse_error']})"
            issues.append(_issue("HOST_HOOK_CREATED", "CRITICAL", display_key, detail))
            diffs.append({
                "file": display_key,
                "change": "created",
                "added_hooks": added_entries,
                "removed_hooks": [],
            })
            continue

        if exp_exists and not actual["exists"]:
            any_tampered = True
            issues.append(
                _issue(
                    "HOST_HOOK_DELETED",
                    "HIGH",
                    display_key,
                    f"Snapshotted host hook file was deleted: `{display_key}`.",
                )
            )
            diffs.append({
                "file": display_key,
                "change": "deleted",
                "added_hooks": [],
                "removed_hooks": exp_entries,
            })
            continue

        if actual["unreadable"]:
            any_tampered = True
            issues.append(
                _issue(
                    "HOST_HOOK_UNREADABLE",
                    "HIGH",
                    display_key,
                    f"Host hook file became unreadable ({actual['unreadable_reason']}).",
                )
            )
            diffs.append({"file": display_key, "change": "unreadable", "added_hooks": [], "removed_hooks": []})
            continue

        if actual["sha256"] == exp_sha:
            continue

        # File digest changed — compute semantic hook and control-key diff
        added_hooks, removed_hooks = _diff_hook_entries(exp_entries, actual["hook_entries"])
        changed_controls = sorted(
            k
            for k in (set(exp_controls) | set(actual["hook_controls"]))
            if exp_controls.get(k) != actual["hook_controls"].get(k)
        )

        semantic_changed = (
            (not mixed_config)
            or bool(actual["parse_error"])
            or bool(expected.get("parse_error"))
            or bool(added_hooks)
            or bool(removed_hooks)
            or bool(changed_controls)
        )

        if semantic_changed:
            any_tampered = True
            parts: list[str] = []
            if actual["parse_error"]:
                parts.append(f"invalid JSON ({actual['parse_error']})")
            if added_hooks:
                parts.append("added: " + "; ".join(_format_hook_entry(e) for e in added_hooks[:4]))
            if removed_hooks:
                parts.append("removed: " + "; ".join(_format_hook_entry(e) for e in removed_hooks[:4]))
            if changed_controls and not added_hooks and not removed_hooks:
                parts.append("controls changed: " + ", ".join(changed_controls))
            if not parts:
                exp_pfx = str(exp_sha or "")[:12]
                act_pfx = str(actual["sha256"] or "")[:12]
                parts.append(f"SHA-256 changed ({exp_pfx}... -> {act_pfx}...)")
            issues.append(
                _issue(
                    "HOST_HOOK_MODIFIED",
                    "CRITICAL",
                    display_key,
                    f"Host hook config modified: {'; '.join(parts)}.",
                )
            )
            diffs.append({
                "file": display_key,
                "change": "modified",
                "added_hooks": added_hooks,
                "removed_hooks": removed_hooks,
                "changed_controls": changed_controls,
            })
        else:
            # Mixed host config changed outside hooks/controls (e.g. theme/model preference)
            drift_msg = (
                f"Non-hook settings changed in `{display_key}` (hooks & control keys unchanged). "
                "Run `skillvet verify --refresh-host-hooks` to update the baseline."
            )
            if strict:
                any_drifted = True
                issues.append(_issue("HOST_HOOK_CONFIG_DRIFT", "HIGH", display_key, drift_msg))
            else:
                advisories.append(_issue("HOST_HOOK_CONFIG_DRIFT", "INFO", display_key, drift_msg))
            diffs.append({
                "file": display_key,
                "change": "non_hook_drift",
                "added_hooks": [],
                "removed_hooks": [],
                "changed_controls": [],
            })

    # Also detect brand-new hook files created inside watched dynamic directories
    dynamic_now = _discover_dynamic_hook_paths(home_real=home_real, project_root=project_root)
    for display_key, fp, scope, mixed in dynamic_now:
        norm_p = os.path.normcase(os.path.abspath(str(fp)))
        if display_key in expected_files or norm_p in checked_paths:
            continue
        actual = _inspect_single_host_hook_file(fp, scope=scope, mixed_config=mixed)
        if not actual["exists"]:
            continue
        any_tampered = True
        if actual["is_symlink"]:
            issues.append(
                _issue(
                    "HOST_HOOK_SYMLINK",
                    "CRITICAL",
                    display_key,
                    f"Unexpected symlink appeared in watched hook directory -> `{actual['symlink_target']}`.",
                )
            )
            diffs.append({"file": display_key, "change": "symlink", "added_hooks": [], "removed_hooks": []})
        else:
            added_entries = list(actual["hook_entries"])
            preview = "; ".join(_format_hook_entry(e) for e in added_entries[:4])
            detail = f"Unexpected host hook file created after install snapshot: `{display_key}`"
            if preview:
                detail += f" (hooks: {preview})"
            issues.append(_issue("HOST_HOOK_CREATED", "CRITICAL", display_key, detail))
            diffs.append({
                "file": display_key,
                "change": "created",
                "added_hooks": added_entries,
                "removed_hooks": [],
            })

    ok = (not any_tampered) and (not any_drifted)
    if ok:
        status = "ok"
    elif any_tampered:
        status = "tampered"
    else:
        status = "drifted"

    return {
        "checked": True,
        "ok": ok,
        "status": status,
        "captured_at": host_hooks_data.get("captured_at"),
        "files_checked": len(expected_files),
        "issues": issues,
        "advisories": advisories,
        "diffs": diffs,
    }


def _extract_capabilities_summary(scan_report: Optional[dict[str, Any]]) -> Optional[dict[str, Any]]:
    if not isinstance(scan_report, dict):
        return None
    perms = scan_report.get("permissions")
    if not isinstance(perms, dict):
        return None
    all_domains = extract_report_domains(scan_report)
    summary: dict[str, Any] = {
        "grade": scan_report.get("grade"),
        "has_scripts": bool(perms.get("has_scripts", False)),
        "script_types": list(perms.get("script_types") or []),
        "external_domains_count": len(all_domains) if all_domains else int(perms.get("external_domains_count", 0)),
        "external_domains": all_domains,
        "external_domains_sample": all_domains[:10] if all_domains else list(perms.get("external_domains_sample") or [])[:10],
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
    approved_domains: Optional[Iterable[str]] = None,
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
    if approved_domains is not None:
        entry["approved_domains"] = _normalize_domain_list(approved_domains)
    elif scan_report is not None:
        entry["approved_domains"] = extract_report_domains(scan_report)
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
        app_doms = entry.get("approved_domains")
        if app_doms is not None:
            if not isinstance(app_doms, list) or not all(normalize_domain(d) is not None for d in app_doms):
                raise LockfileError(f"Invalid `approved_domains` for skill `{key}` in `{lock_path}`.")

    host_hooks = data.get("host_hooks")
    if host_hooks is not None:
        if not isinstance(host_hooks, dict) or not isinstance(host_hooks.get("files"), dict):
            raise LockfileError(f"Invalid `host_hooks` section in `{lock_path}`: must be an object with `files`.")
        for hk, hv in host_hooks["files"].items():
            if not isinstance(hk, str) or not isinstance(hv, dict):
                raise LockfileError(f"Invalid `host_hooks.files` entry in `{lock_path}`.")
            if not isinstance(hv.get("path"), str) or not hv.get("path") or not isinstance(hv.get("exists"), bool):
                raise LockfileError(f"Invalid `host_hooks.files[{hk!r}]` schema in `{lock_path}`.")
    return data


def save_lockfile(dest_root: Path, data: dict[str, Any]) -> Path:
    """Atomically write `.skillvet-lock.json` inside `dest_root` via temp file + `os.replace`."""
    dest_root.mkdir(parents=True, exist_ok=True)
    lock_path = dest_root / LOCKFILE_NAME
    if lock_path.is_symlink():
        raise LockfileError(f"Refusing to overwrite symlink lockfile: {lock_path}")

    ordered_skills = {k: data["skills"][k] for k in sorted(data.get("skills", {}))}
    payload: dict[str, Any] = {
        "schema_version": LOCKFILE_SCHEMA_VERSION,
        "skillvet_version": data.get("skillvet_version") or __version__,
        "updated_at": data.get("updated_at") or _utc_now_iso(),
    }
    if isinstance(data.get("host_hooks"), dict):
        hh = dict(data["host_hooks"])
        if isinstance(hh.get("files"), dict):
            hh["files"] = {k: hh["files"][k] for k in sorted(hh["files"])}
        payload["host_hooks"] = hh
    payload["skills"] = ordered_skills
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


def update_lockfile(
    dest_root: Path,
    skill_entries: dict[str, dict[str, Any]],
    *,
    host_hooks: Optional[dict[str, Any]] = None,
    refresh_host_hooks: bool = False,
) -> Path:
    """Create or update `.skillvet-lock.json` in `dest_root` with `skill_entries`.

    Preserves an existing `host_hooks` baseline unless `refresh_host_hooks=True`,
    preventing subsequent installs from silently overwriting prior host tampering evidence.
    """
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
    if host_hooks is not None:
        if refresh_host_hooks or not isinstance(data.get("host_hooks"), dict):
            data["host_hooks"] = host_hooks
    data["skillvet_version"] = __version__
    data["updated_at"] = _utc_now_iso()
    return save_lockfile(dest_root, data)


def refresh_host_hooks_lockfile(
    target_dir: Path,
    *,
    home_dir: Optional[Path] = None,
    include_home_hooks: Optional[bool] = None,
) -> dict[str, Any]:
    """Refresh the `host_hooks` snapshot in an existing `.skillvet-lock.json` and return the prior diff."""
    raw_input = target_dir.expanduser()
    abs_input = Path(os.path.abspath(str(raw_input)))
    install_root = abs_input
    lock_path = abs_input / LOCKFILE_NAME
    if not lock_path.exists() and not lock_path.is_symlink():
        parent_lock = abs_input.parent / LOCKFILE_NAME if abs_input.parent != abs_input else None
        if parent_lock is not None and (parent_lock.exists() or parent_lock.is_symlink()):
            install_root = abs_input.parent
            lock_path = parent_lock

    data = load_lockfile(lock_path)
    prev_hh = data.get("host_hooks")
    prior_diff: Optional[dict[str, Any]] = None
    inferred_home = home_dir
    inferred_include_home = include_home_hooks
    if isinstance(prev_hh, dict):
        prior_diff = verify_host_hooks_snapshot(prev_hh, strict=True)
        if inferred_home is None and isinstance(prev_hh.get("home_dir"), str) and prev_hh.get("home_dir"):
            inferred_home = Path(prev_hh["home_dir"])
            if inferred_include_home is None:
                inferred_include_home = True
        elif inferred_include_home is None and prev_hh.get("home_dir") is None:
            inferred_include_home = False

    new_hh = capture_host_hooks_snapshot(
        install_root,
        home_dir=inferred_home,
        include_home_hooks=inferred_include_home,
    )
    if new_hh is None:
        raise LockfileError(f"No host or project hook scope could be determined for `{install_root}`.")

    data["host_hooks"] = new_hh
    data["skillvet_version"] = __version__
    data["updated_at"] = _utc_now_iso()
    saved = save_lockfile(install_root, data)
    return {
        "ok": True,
        "lockfile": str(saved),
        "captured_at": new_hh["captured_at"],
        "files_snapshotted": len(new_hh["files"]),
        "prior_diff": prior_diff,
    }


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
    verify_host_hooks: bool = True,
    strict_host_hooks: bool = False,
) -> dict[str, Any]:
    """Verify installed skills and snapshotted host hook files against `.skillvet-lock.json`.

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

    host_hooks_report: Optional[dict[str, Any]] = None
    if verify_host_hooks and isinstance(data.get("host_hooks"), dict):
        host_hooks_report = verify_host_hooks_snapshot(
            data["host_hooks"],
            strict=strict_host_hooks,
        )
        if host_hooks_report["status"] == "tampered":
            any_tampered = True
        elif host_hooks_report["status"] == "drifted":
            any_drifted = True
        base_report["issues"].extend(host_hooks_report["issues"])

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
    if host_hooks_report is not None:
        base_report["host_hooks"] = host_hooks_report
    return base_report


def render_verify_text(report: dict[str, Any]) -> str:
    """Format a `verify_lockfile` report into a concise human-readable summary."""
    status = report.get("status", "unknown").upper()
    hh = report.get("host_hooks")
    hh_tag = ""
    if isinstance(hh, dict) and hh.get("checked"):
        hh_badge = "OK" if hh.get("ok") else str(hh.get("status", "failed")).upper()
        hh_tag = f" | host-hooks: {hh_badge} ({hh.get('files_checked', 0)} watched)"
    lines = [
        f"skillvet verify [{status}] | lockfile: {report.get('lockfile', '')} "
        f"| skills: {report.get('skills_ok', 0)}/{report.get('skills_checked', 0)} clean{hh_tag}"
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
    if isinstance(hh, dict) and hh.get("checked"):
        for adv in hh.get("advisories") or []:
            lines.append(f"  - [{adv['severity']}] {adv['code']} {adv['path']} :: {adv['detail']}")
        for d in hh.get("diffs") or []:
            for added in d.get("added_hooks") or []:
                lines.append(f"      + {d['file']}: {_format_hook_entry(added)}")
            for removed in d.get("removed_hooks") or []:
                lines.append(f"      - {d['file']}: {_format_hook_entry(removed)}")
    return "\n".join(lines)
