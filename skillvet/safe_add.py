"""Fail-closed isolated fetcher & gated installer for external AI Agent Skills.

Flow:
  1. Validate source URL/shorthand upfront (reject *.surge.sh and dangerous git schemes).
  2. Fetch into a fresh temporary staging directory with untrusted Git isolation:
     - GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM=1
     - core.hooksPath=/dev/null
     - init.templateDir=
     - core.fsmonitor=false
     - protocol.allow=never (only https, plus http when validated loopback)
     - protocol.file.allow=never
     - protocol.ext.allow=never
     - core.sshCommand=ssh
     - filter.lfs.* cleared / required=false
     - --depth 1 --no-recurse-submodules
     (Local directory sources are copied read-only excluding `.git/` with symlink checks.)
  3. Run `skillvet.scanner.scan_directory(..., include_tests=True)` on each target skill.
  4. Refuse installation unless verdict is PASS (or REVIEW with explicit `--allow-review`).
  5. Copy approved skill(s) cleanly into destination without `.git/`.
"""

from __future__ import annotations

from collections import Counter
import ctypes
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, NamedTuple
from urllib.parse import urlparse

from . import scanner as _scanner_mod
from ._bare_git import (
    BareGitError,
    BareGitTree,
    clone_bare_repo,
    extract_virtual_skill_frontmatter_name,
    materialize_bare_subtree,
    read_bare_tree,
    rev_parse_head,
)
from ._fs_boundary import check_contained_symlink
from ._lockfile import (
    LOCKFILE_NAME,
    LockfileError,
    build_lockfile_entry,
    capture_host_hooks_snapshot,
    diff_approved_domains,
    extract_report_domains,
    get_entry_approved_domains,
    is_tree_readonly_root,
    load_lockfile,
    make_tree_readonly,
    make_tree_writable,
    rmtree_force,
    update_lockfile,
    verify_host_hooks_snapshot,
)
from .core.net_policy import (
    SURGE_SH_HOST_RE as SURGE_SH_RE,
    is_loopback_host,
    is_surge_sh_host,
    normalize_host,
)
from .scanner import (
    discover_blob_skill_roots,
    discover_skill_roots,
    scan_blob_tree,
    scan_directory,
    scan_plugin_root,
)

GITHUB_SHORTHAND_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
KIT_NAME_RE = re.compile(r"(?i)-kit(?:\.git)?$")
_WIN_DRIVE_PATH_RE = re.compile(r"^[A-Za-z]:(?:[\\/]|$)")
_FRONTMATTER_NAME_RE = re.compile(r"^name\s*:\s*(.+?)\s*$")
_DANGEROUS_GIT_ENV_KEYS = frozenset({
    "GIT_CONFIG",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_SYSTEM",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_ASKPASS",
    "SSH_ASKPASS",
    "GIT_PROXY_COMMAND",
    "GIT_EXEC_PATH",
    "GIT_TEMPLATE_DIR",
    "GIT_EXTERNAL_DIFF",
    "GIT_SEQUENCE_EDITOR",
    "GIT_EDITOR",
})
_DANGEROUS_GIT_ENV_PREFIXES = ("GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_")

TARGET_DEST_MAP = {
    "agents": Path(".agents") / "skills",
    "claude": Path(".claude") / "skills",
    "codex": Path(".codex") / "skills",
    "cursor": Path(".cursor") / "skills",
    "gemini": Path(".gemini") / "config" / "skills",
}


class SafeAddError(RuntimeError):
    """Raised when source validation, isolated fetch, or destination write fails."""


def _is_explicit_local_path(source: str) -> bool:
    """Return True when `source` syntactically refers to a local filesystem path."""
    if source in (".", ".."):
        return True
    if source.startswith(("./", "../", ".\\", "..\\", "/", "\\", "~")):
        return True
    if _WIN_DRIVE_PATH_RE.match(source):
        return True
    return False


def _derive_source_repo_name(kind: str, normalized: str) -> str:
    """Derive a clean repository/directory name without truncating dots like `next.js-helper`."""
    if kind == "local":
        return Path(normalized).name
    parsed = urlparse(normalized)
    leaf = parsed.path.rstrip("/").rsplit("/", 1)[-1]
    if leaf.lower().endswith(".git"):
        leaf = leaf[:-4]
    return leaf


def _extract_skill_frontmatter_name(skill_dir: Path) -> str | None:
    """Extract top-level YAML frontmatter `name:` from `SKILL.md` / `skill.md` if present."""
    try:
        dir_real = skill_dir.resolve()
    except (OSError, RuntimeError):
        return None
    skill_md: Path | None = None
    try:
        entries = sorted(skill_dir.iterdir(), key=lambda p: (p.name != "SKILL.md", p.name != "skill.md", p.name))
    except OSError:
        entries = []
    for cand in entries:
        if cand.name.lower() != "skill.md":
            continue
        if cand.is_symlink():
            if not check_contained_symlink(cand, dir_real, parent_rel=Path(".")).contained:
                continue
        if cand.is_file():
            skill_md = cand
            break
    if skill_md is None:
        return None
    try:
        with skill_md.open("rb") as fh:
            raw = fh.read(8192)
    except OSError:
        return None
    text = raw.decode("utf-8", errors="replace").lstrip("\ufeff")
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return None
    for line in lines[1:]:
        stripped = line.strip()
        if stripped in ("---", "..."):
            break
        m = _FRONTMATTER_NAME_RE.match(line)
        if not m:
            continue
        val = m.group(1).strip()
        if not val:
            return None
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1].strip()
        else:
            # Strip trailing inline YAML comment when unquoted (`name: my-skill # note`)
            val = re.sub(r"\s+#.*$", "", val).strip()
        return val or None
    return None


def normalize_source(source: str) -> tuple[str, str, list[str]]:
    """Return (kind: 'local'|'git', normalized_target, warnings)."""
    warnings: list[str] = []
    local_path = Path(source).expanduser()
    if local_path.exists():
        if not local_path.is_dir():
            raise SafeAddError(f"Local source is not a directory: {local_path}")
        return "local", str(local_path.resolve()), warnings

    if _is_explicit_local_path(source):
        raise SafeAddError(f"Local source path does not exist: {local_path}")

    if GITHUB_SHORTHAND_RE.match(source):
        owner_part, repo_part = source.split("/", 1)
        if owner_part in (".", "..") or repo_part in (".", ".."):
            raise SafeAddError(f"Invalid GitHub repository shorthand `{source}`.")
        clean_repo = repo_part[:-4] if repo_part.lower().endswith(".git") else repo_part
        if not clean_repo or clean_repo in (".", ".."):
            raise SafeAddError(f"Invalid GitHub repository shorthand `{source}`.")
        if KIT_NAME_RE.search(clean_repo):
            warnings.append(
                f"Repository `{source}` uses the `*-kit` suffix seen in LeaderboardCoup Wave 2 — verify repo provenance carefully."
            )
        return "git", f"https://github.com/{owner_part}/{clean_repo}.git", warnings

    try:
        parsed = urlparse(source)
        scheme = parsed.scheme.lower()
        raw_host = parsed.hostname or ""
        host = normalize_host(raw_host)
        _ = parsed.port
    except ValueError as exc:
        raise SafeAddError(f"Malformed source URL `{source}`: {exc}") from exc

    if scheme not in ("https", "http"):
        raise SafeAddError(
            f"Unsupported or unsafe remote scheme `{scheme or 'none'}` in `{source}`. "
            "Only `owner/repo`, `https://...`, or an existing local directory are allowed."
        )
    if is_surge_sh_host(raw_host, include_apex=True):
        raise SafeAddError(
            f"Blocked ephemeral `*.surge.sh` source `{source}` (high-risk LeaderboardCoup stager domain)."
        )
    if scheme == "http" and not is_loopback_host(host, allow_unspecified=False, allow_127_cidr=False):
        raise SafeAddError(f"Refusing plaintext HTTP remote source `{source}`; use HTTPS.")

    repo_leaf = parsed.path.rstrip("/").rsplit("/", 1)[-1]
    if KIT_NAME_RE.search(repo_leaf):
        warnings.append(
            f"Repository `{source}` uses the `*-kit` suffix seen in LeaderboardCoup Wave 2 — verify repo provenance carefully."
        )
    return "git", source, warnings


def build_isolated_git_clone_cmd(url: str, dest: Path) -> list[str]:
    """Build a fail-closed `git clone` command that disables hooks, filters, redirects, and unsafe protocols."""
    try:
        scheme = urlparse(url).scheme.lower()
    except ValueError as exc:
        raise SafeAddError(f"Malformed git source URL `{url}`: {exc}") from exc
    cmd = [
        "git",
        "-c", "core.hooksPath=/dev/null",
        "-c", "init.templateDir=",
        "-c", "core.fsmonitor=false",
        "-c", "core.autocrlf=false",
        "-c", "http.followRedirects=false",
        "-c", "protocol.allow=never",
        "-c", "protocol.https.allow=always",
    ]
    if scheme == "http":
        cmd.extend(["-c", "protocol.http.allow=always"])
    cmd.extend([
        "-c", "protocol.file.allow=never",
        "-c", "protocol.ext.allow=never",
        "-c", "core.sshCommand=ssh",
        "-c", "filter.lfs.clean=",
        "-c", "filter.lfs.smudge=",
        "-c", "filter.lfs.process=",
        "-c", "filter.lfs.required=false",
        "clone",
        "--depth", "1",
        "--no-recurse-submodules",
        "--",
        url,
        str(dest),
    ])
    return cmd


def _build_isolated_git_env(base_env: dict[str, str] | None = None) -> dict[str, str]:
    """Build an isolated subprocess environment that strips dangerous Git injection variables."""
    raw_env = os.environ if base_env is None else base_env
    env = {
        k: v
        for k, v in raw_env.items()
        if k.upper() not in _DANGEROUS_GIT_ENV_KEYS
        and not k.upper().startswith(_DANGEROUS_GIT_ENV_PREFIXES)
    }
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_LFS_SKIP_SMUDGE"] = "1"
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    return env


def _sanitize_install_name(raw_name: str) -> str:
    """Derive a safe single-segment destination directory name or fail closed."""
    parts = [p for p in raw_name.replace("\\", "/").split("/") if p]
    if any(p in (".", "..") for p in parts):
        raise SafeAddError(
            f"Refusing traversal segment in skill destination name `{raw_name}`."
        )
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", raw_name).strip(".-")
    if not cleaned or cleaned in (".", "..") or "/" in cleaned or "\\" in cleaned:
        raise SafeAddError(
            f"Refusing unsafe skill destination name derived from `{raw_name}`."
        )
    return cleaned


def _validate_internal_symlink(
    link_path: Path,
    rel_dir: Path,
    src_real: Path,
    kind_label: str,
) -> str:
    """Validate that a symlink inside `src_root` is relative and stays inside `src_real` at every hop."""
    res = check_contained_symlink(link_path, src_real, parent_rel=rel_dir)
    if not res.contained:
        if res.reason == "readlink_error":
            raise SafeAddError(f"Failed to read symlink {kind_label} `{link_path}`.")
        if res.reason == "absolute":
            raise SafeAddError(
                f"Refusing absolute symlink {kind_label} inside skill root: {link_path} -> {res.raw_target}"
            )
        if res.reason == "loop":
            raise SafeAddError(
                f"Refusing symlink loop {kind_label} inside skill root: {link_path} -> {res.raw_target}"
            )
        raise SafeAddError(
            f"Refusing symlink {kind_label} escaping skill root ({res.reason}): {link_path} -> {res.raw_target}"
        )
    return res.raw_target


class _ValidatedTree(NamedTuple):
    src_real: Path
    has_git: bool
    has_multi_hardlink: bool
    symlinks: tuple[tuple[Path, str, bool], ...]


_CLONE_NOFOLLOW = 0x0001
_LIBSYSTEM_CLONEFILE: Any = None
_LIBSYSTEM_CLONEFILE_CHECKED = False


def _get_apfs_clonefile() -> Any:
    """Lazily resolve macOS libc `clonefile(2)` (returns None on non-macOS or failure)."""
    global _LIBSYSTEM_CLONEFILE, _LIBSYSTEM_CLONEFILE_CHECKED
    if _LIBSYSTEM_CLONEFILE_CHECKED:
        return _LIBSYSTEM_CLONEFILE
    _LIBSYSTEM_CLONEFILE_CHECKED = True
    if sys.platform != "darwin":
        return None
    try:
        lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
        fn = lib.clonefile
        fn.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint32]
        fn.restype = ctypes.c_int
        _LIBSYSTEM_CLONEFILE = fn
    except (OSError, AttributeError):
        _LIBSYSTEM_CLONEFILE = None
    return _LIBSYSTEM_CLONEFILE


def _try_apfs_clonefile(src: Path, dst: Path) -> bool:
    """Attempt copy-on-write APFS clone with `CLONE_NOFOLLOW`; returns False on any error."""
    fn = _get_apfs_clonefile()
    if fn is None:
        return False
    try:
        rc = fn(os.fsencode(str(src)), os.fsencode(str(dst)), _CLONE_NOFOLLOW)
    except (OSError, ValueError, TypeError):
        return False
    return rc == 0


def _clone_or_copy2(src: str, dst: str, *, follow_symlinks: bool = True) -> str:
    """Copy a single regular file using APFS `clonefile` when safe, falling back to `shutil.copy2`."""
    fn = _get_apfs_clonefile()
    if fn is not None:
        try:
            st = os.lstat(src)
            if stat.S_ISREG(st.st_mode) and st.st_nlink == 1:
                if fn(os.fsencode(src), os.fsencode(dst), _CLONE_NOFOLLOW) == 0:
                    return dst
        except (OSError, ValueError, TypeError):
            pass
    return shutil.copy2(src, dst, follow_symlinks=follow_symlinks)


def _inspect_copy_source_tree(src_root: Path, *, boundary_root: Path | None = None) -> _ValidatedTree:
    """Single-pass `os.scandir` validation of `src_root` containment, symlinks, hardlinks, and special files."""
    try:
        src_real = src_root.resolve()
    except (OSError, RuntimeError) as exc:
        raise SafeAddError(f"Failed to resolve skill source root `{src_root}`: {exc}") from exc

    if boundary_root is not None:
        try:
            boundary_real = boundary_root.resolve()
            src_real.relative_to(boundary_real)
        except (ValueError, OSError, RuntimeError) as exc:
            raise SafeAddError(
                f"Refusing skill source root escaping staging boundary: {src_root}"
            ) from exc
    elif src_root.is_symlink():
        try:
            parent_real = src_root.parent.resolve()
            src_real.relative_to(parent_real)
        except (ValueError, OSError, RuntimeError) as exc:
            raise SafeAddError(
                f"Refusing symlink skill root escaping boundary: {src_root}"
            ) from exc

    if not src_real.is_dir():
        raise SafeAddError(f"Skill source root is not a valid directory: {src_root}")

    has_git = False
    has_multi_hardlink = False
    symlinks: list[tuple[Path, str, bool]] = []
    stack: list[tuple[Path, Path]] = [(src_root, Path("."))]

    while stack:
        cur, rel_dir = stack.pop()
        try:
            with os.scandir(cur) as it:
                entries = list(it)
        except OSError as exc:
            raise SafeAddError(f"Failed to inspect source directory `{cur}`: {exc}") from exc

        for entry in entries:
            name = entry.name
            if name == ".git":
                has_git = True
                continue
            entry_path = cur / name
            rel_entry = rel_dir / name if rel_dir != Path(".") else Path(name)
            try:
                is_sym = entry.is_symlink()
            except OSError as exc:
                raise SafeAddError(f"Failed to inspect source entry `{entry_path}`: {exc}") from exc
            if is_sym:
                try:
                    is_sym_dir = entry.is_dir(follow_symlinks=True)
                except OSError:
                    is_sym_dir = False
                raw_link = _validate_internal_symlink(
                    entry_path,
                    rel_dir,
                    src_real,
                    "directory" if is_sym_dir else "file",
                )
                symlinks.append((rel_entry, raw_link, is_sym_dir))
                continue

            try:
                is_dir = entry.is_dir(follow_symlinks=False)
            except OSError as exc:
                raise SafeAddError(f"Failed to inspect source entry `{entry_path}`: {exc}") from exc
            if is_dir:
                stack.append((entry_path, rel_entry))
                continue

            try:
                st = entry.stat(follow_symlinks=False)
            except OSError as exc:
                raise SafeAddError(f"Failed to inspect source file `{entry_path}`: {exc}") from exc
            if not stat.S_ISREG(st.st_mode):
                raise SafeAddError(f"Refusing non-regular special file inside skill root: {entry_path}")
            if st.st_nlink > 1:
                has_multi_hardlink = True

    return _ValidatedTree(
        src_real=src_real,
        has_git=has_git,
        has_multi_hardlink=has_multi_hardlink,
        symlinks=tuple(symlinks),
    )


def _validate_copy_source_tree(src_root: Path, *, boundary_root: Path | None = None) -> Path:
    """Validate `src_root` containment and every entry (symlinks & special files) before copying."""
    return _inspect_copy_source_tree(src_root, boundary_root=boundary_root).src_real


def _verify_dst_symlinks(dst_root: Path, symlinks: tuple[tuple[Path, str, bool], ...]) -> None:
    if not symlinks:
        return
    dst_real = dst_root.resolve()
    for rel_link, _raw_link, _is_dir in symlinks:
        out_link = dst_real / rel_link
        out_check = check_contained_symlink(out_link, dst_real, parent_rel=rel_link.parent)
        if not out_check.contained:
            try:
                out_link.unlink()
            except OSError:
                pass
            raise SafeAddError(
                f"Refusing symlink escaping destination root after copy ({out_check.reason}): {out_link}"
            )


def _copy_tree_safely(
    src_root: Path,
    dst_root: Path,
    *,
    boundary_root: Path | None = None,
    _validated: _ValidatedTree | None = None,
    allow_move: bool = False,
) -> None:
    """Copy directory contents excluding `.git/`, refusing any symlink escaping `src_root` or special files."""
    info = _validated if _validated is not None else _inspect_copy_source_tree(src_root, boundary_root=boundary_root)
    src_real = info.src_real

    # Fast paths (zero byte copy) when the validated tree has no `.git/`, no multi-hardlinks,
    # and `dst_root` does not already exist. Preserves exact permissions, symlinks, and containment.
    can_fast_tree = (
        not info.has_git
        and not info.has_multi_hardlink
        and not dst_root.exists()
        and not dst_root.is_symlink()
    )
    if can_fast_tree:
        try:
            dst_root.parent.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise SafeAddError(f"Failed to prepare destination directory `{dst_root}`: {exc}") from exc

        # Tier A: Same-filesystem atomic `os.rename` when moving out of an isolated staging dir
        if allow_move:
            try:
                same_dev = os.stat(src_real).st_dev == os.stat(dst_root.parent).st_dev
            except OSError:
                same_dev = False
            if same_dev:
                try:
                    os.rename(src_real, dst_root)
                    _verify_dst_symlinks(dst_root, info.symlinks)
                    return
                except OSError:
                    pass

        # Tier B: macOS APFS directory `clonefile(2)` CoW clone (independent copy, safe fallback)
        if _try_apfs_clonefile(src_real, dst_root):
            _verify_dst_symlinks(dst_root, info.symlinks)
            return

    # Tier C: Portable validated copy fallback (handles `.git/`, hardlinks, cross-device, Linux/Windows)
    try:
        dst_root.mkdir(parents=True, exist_ok=True)
        dst_real = dst_root.resolve()
    except OSError as exc:
        raise SafeAddError(f"Failed to prepare destination directory `{dst_root}`: {exc}") from exc

    created_symlinks: list[tuple[Path, Path]] = []
    stack: list[tuple[Path, Path]] = [(src_root, Path("."))]
    while stack:
        cur, rel_dir = stack.pop()
        try:
            with os.scandir(cur) as it:
                entries = list(it)
        except OSError as exc:
            raise SafeAddError(f"Failed to read source directory `{cur}`: {exc}") from exc

        out_cur = dst_real / rel_dir if rel_dir != Path(".") else dst_real
        try:
            out_cur.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise SafeAddError(f"Failed to create destination subdirectory `{out_cur}`: {exc}") from exc

        for entry in entries:
            name = entry.name
            # Never copy `.git` directory into installed skill or staging copy.
            if name == ".git":
                continue
            entry_path = cur / name
            rel_entry = rel_dir / name if rel_dir != Path(".") else Path(name)
            out_path = out_cur / name

            try:
                is_sym = entry.is_symlink()
            except OSError as exc:
                raise SafeAddError(f"Failed to inspect source entry `{entry_path}`: {exc}") from exc
            if is_sym:
                try:
                    is_sym_dir = entry.is_dir(follow_symlinks=True)
                except OSError:
                    is_sym_dir = False
                raw_link = _validate_internal_symlink(
                    entry_path,
                    rel_dir,
                    src_real,
                    "directory" if is_sym_dir else "file",
                )
                try:
                    if is_sym_dir:
                        os.symlink(raw_link, out_path, target_is_directory=True)
                    else:
                        os.symlink(raw_link, out_path)
                except OSError as exc:
                    kind_lbl = "directory" if is_sym_dir else "file"
                    raise SafeAddError(f"Failed to create symlink {kind_lbl} `{out_path}`: {exc}") from exc
                out_check = check_contained_symlink(out_path, dst_real, parent_rel=rel_dir)
                if not out_check.contained:
                    try:
                        out_path.unlink()
                    except OSError:
                        pass
                    kind_lbl = "directory" if is_sym_dir else "file"
                    raise SafeAddError(
                        f"Refusing symlink {kind_lbl} escaping destination root ({out_check.reason}): {out_path}"
                    )
                created_symlinks.append((out_path, rel_dir))
                continue

            try:
                is_dir = entry.is_dir(follow_symlinks=False)
            except OSError as exc:
                raise SafeAddError(f"Failed to inspect source entry `{entry_path}`: {exc}") from exc
            if is_dir:
                stack.append((entry_path, rel_entry))
                continue

            try:
                st = entry.stat(follow_symlinks=False)
            except OSError as exc:
                raise SafeAddError(f"Failed to inspect source file `{entry_path}`: {exc}") from exc
            if not stat.S_ISREG(st.st_mode):
                raise SafeAddError(f"Refusing non-regular special file inside skill root: {entry_path}")
            try:
                _clone_or_copy2(str(entry_path), str(out_path))
            except (shutil.Error, OSError) as exc:
                raise SafeAddError(f"Failed to copy file `{entry_path}` -> `{out_path}`: {exc}") from exc

    # Final post-copy pass in case chained symlinks depended on later entries
    for out_link, out_rel_dir in created_symlinks:
        out_check = check_contained_symlink(out_link, dst_real, parent_rel=out_rel_dir)
        if not out_check.contained:
            try:
                out_link.unlink()
            except OSError:
                pass
            raise SafeAddError(
                f"Refusing symlink escaping destination root after copy ({out_check.reason}): {out_link}"
            )


def _check_cloned_git_config_safe(staging_dir: Path) -> None:
    """Fail closed if cloned repo config unexpectedly carries dangerous execution keys."""
    cfg = staging_dir / ".git" / "config"
    if not cfg.is_file():
        return
    try:
        txt = cfg.read_text(encoding="utf-8", errors="ignore").lower()
    except OSError as exc:
        raise SafeAddError(f"Failed to read cloned repository .git/config: {exc}") from exc
    for forbidden in ("uploadpack", "receivepack", "gitproxy", "sshcommand", "fsmonitor"):
        if re.search(rf"^\s*{forbidden}\s*=", txt, re.M):
            raise SafeAddError(f"Cloned repository .git/config contains forbidden key `{forbidden}`.")


def _terminate_process_group(proc: subprocess.Popen[str], pgid: int | None) -> None:
    """Terminate a child process and its entire process group so git helpers are never orphaned."""
    if os.name == "posix" and pgid is not None:
        try:
            os.killpg(pgid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        except OSError:
            pass
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            pass

        # Wait briefly for any grandchildren (e.g. git index-pack) in the process group to exit
        deadline = time.monotonic() + 1.0
        while True:
            try:
                os.killpg(pgid, 0)
            except (ProcessLookupError, OSError):
                break
            if time.monotonic() >= deadline:
                try:
                    os.killpg(pgid, signal.SIGKILL)
                except OSError:
                    pass
                break
            time.sleep(0.05)

        if proc.poll() is None:
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                pass
        return

    # Windows / fallback when process-group signaling is unavailable
    if proc.poll() is None:
        try:
            proc.terminate()
            proc.wait(timeout=3)
        except (OSError, subprocess.TimeoutExpired):
            try:
                proc.kill()
                proc.wait(timeout=3)
            except (OSError, subprocess.TimeoutExpired):
                pass


def _run_isolated_git_clone(
    cmd: list[str],
    *,
    env: dict[str, str],
    timeout: float = 120.0,
) -> tuple[int, str, str]:
    """Run isolated `git clone` in its own session/process group and clean up the group on timeout/interrupt."""
    popen_kwargs: dict[str, Any] = {
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": True,
        "env": env,
    }
    if os.name == "posix":
        popen_kwargs["start_new_session"] = True
    elif hasattr(subprocess, "CREATE_NEW_PROCESS_GROUP"):
        popen_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP

    try:
        proc = subprocess.Popen(cmd, **popen_kwargs)
    except FileNotFoundError as exc:
        raise SafeAddError(f"Required executable `{cmd[0]}` not found on PATH: {exc}") from exc
    except OSError as exc:
        raise SafeAddError(f"Failed to execute isolated git clone: {exc}") from exc
    pgid = proc.pid if os.name == "posix" else None
    completed_cleanly = False
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
        completed_cleanly = True
        return proc.returncode, stdout or "", stderr or ""
    except subprocess.TimeoutExpired as exc:
        _terminate_process_group(proc, pgid)
        try:
            proc.communicate(timeout=2)
        except (subprocess.TimeoutExpired, OSError):
            pass
        raise SafeAddError(f"Isolated git clone timed out after {int(timeout)}s.") from exc
    except BaseException:
        _terminate_process_group(proc, pgid)
        raise
    finally:
        if not completed_cleanly and proc.poll() is None:
            _terminate_process_group(proc, pgid)
        for stream in (proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass


def _disambiguate_skill_labels(
    skill_roots: list[Path],
    staging: Path,
    *,
    root_label: str | None = None,
) -> list[tuple[Path, str]]:
    """Return `(skill_root, label)` pairs, disambiguating case-insensitive basename collisions."""
    base_names = {
        sr: (root_label if (sr == staging and root_label) else sr.name)
        for sr in skill_roots
    }
    name_counts = Counter(name.lower() for name in base_names.values())
    pairs: list[tuple[Path, str]] = []
    for sr in skill_roots:
        base_name = base_names[sr]
        if name_counts[base_name.lower()] > 1 and sr != staging:
            try:
                label = sr.relative_to(staging).as_posix()
            except ValueError:
                label = base_name
        else:
            label = base_name
        pairs.append((sr, label))
    return pairs


def _has_skill_md(skill_dir: Path, staging_real: Path) -> bool:
    """Return True if `skill_dir` directly contains a regular `SKILL.md` (case-insensitive) inside `staging_real`."""
    try:
        entries = list(skill_dir.iterdir())
    except OSError:
        return False
    for entry in entries:
        if entry.name.lower() != "skill.md":
            continue
        if entry.is_symlink():
            if not check_contained_symlink(entry, staging_real).contained:
                continue
        if entry.is_file():
            return True
    return False


def _ensure_skill_roots_within_staging(skill_roots: list[Path], staging: Path) -> None:
    """Defense-in-depth: refuse any discovered skill root whose resolved path escapes `staging`."""
    staging_real = staging.resolve()
    for sr in skill_roots:
        try:
            sr_real = sr.resolve()
            sr_real.relative_to(staging_real)
        except (ValueError, OSError, RuntimeError) as exc:
            raise SafeAddError(
                f"Refusing discovered skill root escaping staging boundary: {sr}"
            ) from exc
        if sr != staging:
            try:
                rel_parts = sr.relative_to(staging).parts
            except ValueError as exc:
                raise SafeAddError(
                    f"Refusing discovered skill root outside staging directory: {sr}"
                ) from exc
            cur_probe = staging
            for part in rel_parts:
                cur_probe = cur_probe / part
                if cur_probe.is_symlink():
                    sym_check = check_contained_symlink(cur_probe, staging_real)
                    if not sym_check.contained:
                        raise SafeAddError(
                            f"Refusing symlink skill root escaping staging boundary ({sym_check.reason}): {cur_probe}"
                        )


_EXEC_MAGIC_PREFIXES = (
    b"\x7fELF",
    b"\xfe\xed\xfa\xce",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
    b"\xbe\xba\xfe\xca",
)


def _has_binary_exec_magic(head: bytes) -> bool:
    if head.startswith(_EXEC_MAGIC_PREFIXES):
        return True
    if head.startswith(b"MZ") and b"PE\x00\x00" in head[:1024]:
        return True
    return False


def _disambiguate_virtual_skill_labels(
    prefixes: list[str],
    *,
    root_label: str,
) -> list[tuple[str, str]]:
    """Return `(prefix, label)` pairs for virtual bare-git skill roots, matching `_disambiguate_skill_labels`."""
    base_names = {
        pfx: (root_label if pfx == "" else pfx.rsplit("/", 1)[-1])
        for pfx in prefixes
    }
    name_counts = Counter(name.lower() for name in base_names.values())
    pairs: list[tuple[str, str]] = []
    for pfx in prefixes:
        base_name = base_names[pfx]
        if name_counts[base_name.lower()] > 1 and pfx != "":
            label = pfx
        else:
            label = base_name
        pairs.append((pfx, label))
    return pairs


def _install_planned_directory(
    *,
    final_dir: Path,
    dest_root_real: Path,
    force: bool,
    read_only_enabled: bool,
    populate_stage: Any,
) -> None:
    """Atomically install/replace `final_dir` via staging dir, with read-only unlock & rollback."""
    if final_dir.is_symlink():
        raise SafeAddError(f"Refusing to overwrite symlink destination: {final_dir}")
    existing_dest = final_dir.exists()
    if existing_dest and not force:
        raise SafeAddError(
            f"Destination already exists: {final_dir}. Re-run with --force to overwrite."
        )
    if existing_dest:
        final_real = final_dir.resolve()
        if (
            final_dir.is_symlink()
            or final_real == dest_root_real
            or final_real.parent != dest_root_real
        ):
            raise SafeAddError(f"Refusing destination outside target root: {final_dir}")

    tmp_tag = final_dir.name[:32]
    try:
        stage_holder = Path(
            tempfile.mkdtemp(prefix=f".{tmp_tag}.skillvet-tmp-", dir=dest_root_real)
        )
    except OSError as exc:
        raise SafeAddError(
            f"Failed to prepare staging directory in `{dest_root_real}`: {exc}"
        ) from exc

    stage_dir = stage_holder / final_dir.name
    backup_holder: Path | None = None
    backup_dir: Path | None = None
    prev_was_readonly = False
    unlocked_existing = False
    moved_existing = False
    swapped = False
    try:
        populate_stage(stage_dir)
        if final_dir.is_symlink():
            raise SafeAddError(f"Refusing to overwrite symlink destination: {final_dir}")
        if final_dir.exists():
            if not force:
                raise SafeAddError(
                    f"Destination already exists: {final_dir}. Re-run with --force to overwrite."
                )
            final_real = final_dir.resolve()
            if final_real == dest_root_real or final_real.parent != dest_root_real:
                raise SafeAddError(f"Refusing destination outside target root: {final_dir}")
            prev_was_readonly = is_tree_readonly_root(final_dir)
            make_tree_writable(final_dir)
            unlocked_existing = True
            backup_holder = Path(
                tempfile.mkdtemp(prefix=f".{tmp_tag}.skillvet-bak-", dir=dest_root_real)
            )
            backup_dir = backup_holder / "prev"
            os.rename(final_dir, backup_dir)
            moved_existing = True
        os.rename(stage_dir, final_dir)
        swapped = True
    except BaseException as exc:
        if moved_existing and backup_dir is not None and not swapped:
            try:
                if not final_dir.exists() and backup_dir.exists():
                    os.rename(backup_dir, final_dir)
            except OSError:
                pass
        if unlocked_existing and prev_was_readonly and not swapped and final_dir.exists():
            try:
                make_tree_readonly(final_dir)
            except OSError:
                pass
        if isinstance(exc, BareGitError):
            raise SafeAddError(str(exc)) from exc
        if isinstance(exc, OSError):
            raise SafeAddError(
                f"Failed to replace existing destination `{final_dir}`: {exc}"
            ) from exc
        raise
    finally:
        rmtree_force(stage_holder)
        if backup_holder is not None:
            if swapped or (backup_dir is not None and not backup_dir.exists()):
                rmtree_force(backup_holder)

    if read_only_enabled:
        make_tree_readonly(final_dir)


def _load_existing_lockfile_data(
    dest_root: Path,
    *,
    strict: bool,
    warnings: list[str],
) -> dict[str, Any] | None:
    """Load an existing `.skillvet-lock.json` in `dest_root` if present."""
    existing_lock = dest_root / LOCKFILE_NAME
    if not (existing_lock.exists() or existing_lock.is_symlink()):
        return None
    try:
        return load_lockfile(existing_lock)
    except LockfileError as exc:
        if strict:
            raise SafeAddError(
                f"Refusing to install into directory with invalid lockfile: {exc}"
            ) from exc
        warnings.append(f"Could not read existing lockfile for domain diff preview: {exc}")
        return None


def _evaluate_upgrade_domain_diffs(
    existing_lock_data: dict[str, Any] | None,
    planned_reports: list[tuple[str, dict[str, Any] | None]],
) -> tuple[dict[str, dict[str, Any]], dict[str, list[str]]]:
    """Compute per-skill outbound domain set-diffs against previously approved lockfile entries."""
    domain_diffs: dict[str, dict[str, Any]] = {}
    unapproved_additions: dict[str, list[str]] = {}
    if not isinstance(existing_lock_data, dict):
        return domain_diffs, unapproved_additions

    existing_skills = existing_lock_data.get("skills")
    if not isinstance(existing_skills, dict):
        return domain_diffs, unapproved_additions

    for install_name, scan_report in planned_reports:
        prev_entry = existing_skills.get(install_name)
        if not isinstance(prev_entry, dict):
            continue
        prev_domains, prev_complete = get_entry_approved_domains(prev_entry)
        new_domains = extract_report_domains(scan_report)
        diff = diff_approved_domains(prev_domains, new_domains)
        diff["previous_complete"] = prev_complete
        domain_diffs[install_name] = diff
        if diff["added"]:
            unapproved_additions[install_name] = list(diff["added"])

    return domain_diffs, unapproved_additions


def _prepare_host_hooks_for_install(
    dest_root_real: Path,
    *,
    existing_lock_data: dict[str, Any] | None,
    snapshot_host_hooks: bool,
    refresh_host_hooks: bool,
    host_home: Path | None,
    warnings: list[str],
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Capture an install-time host hook snapshot while preserving prior baselines unless refreshed."""
    if not snapshot_host_hooks:
        return None, None

    existing_hh = (
        existing_lock_data.get("host_hooks")
        if isinstance(existing_lock_data, dict)
        else None
    )
    if isinstance(existing_hh, dict) and not refresh_host_hooks:
        prior_check = verify_host_hooks_snapshot(existing_hh, strict=False)
        if not prior_check.get("ok"):
            warnings.append(
                "Existing host hook snapshot already shows drift or tampering; "
                "preserving original baseline (run `skillvet verify` to inspect)."
            )
        return None, {
            "status": "preserved",
            "captured_at": existing_hh.get("captured_at"),
            "files_watched": len(existing_hh.get("files") or {}),
        }

    captured = capture_host_hooks_snapshot(dest_root_real, home_dir=host_home)
    if captured is None:
        return None, None
    return captured, {
        "status": "refreshed" if (isinstance(existing_hh, dict) and refresh_host_hooks) else "captured",
        "captured_at": captured.get("captured_at"),
        "files_watched": len(captured.get("files") or {}),
    }


def _safe_add_bare_git(
    normalized: str,
    *,
    warnings: list[str],
    resolved_dest_root: Path,
    skill_name: str | None,
    allow_review: bool,
    force: bool,
    dry_run: bool,
    writable: bool,
    approve_new_domains: bool,
    snapshot_host_hooks: bool,
    refresh_host_hooks: bool,
    host_home: Path | None,
    clone_timeout: float,
) -> dict[str, Any]:
    """Bare-git streaming pre-gate: zero working-tree disk materialization on dry-run or reject."""
    env = _build_isolated_git_env()
    with tempfile.TemporaryDirectory(prefix="skillvet-bare-") as tmp:
        bare_dir = Path(tmp) / "repo.git"
        try:
            clone_bare_repo(normalized, bare_dir, timeout=clone_timeout, env=env)
            tree: BareGitTree = read_bare_tree(bare_dir, timeout=clone_timeout, env=env)
        except BareGitError as exc:
            raise SafeAddError(str(exc)) from exc

        commit_sha = tree.commit_sha
        scan_files: dict[str, bytes] = dict(tree.files)
        scan_oversized: dict[str, int] = {}
        for rel, (_sha, actual_size, head_4k) in tree.oversized_files.items():
            # Preserve executable header magic in-memory so oversized binaries are caught
            # immediately without allocating multi-MB blobs; unbuffered non-media blobs
            # always fail closed above MAX_FILE_BYTES.
            if _has_binary_exec_magic(head_4k):
                scan_files[rel] = head_4k
            else:
                scan_oversized[rel] = max(actual_size, _scanner_mod.MAX_FILE_BYTES + 1)

        discovered_roots = discover_blob_skill_roots(
            scan_files,
            tree.symlinks,
            oversized_files=scan_oversized,
        )
        if not discovered_roots:
            raise SafeAddError("No SKILL.md found in fetched source.")

        repo_fallback_name = _derive_source_repo_name("git", normalized)
        frontmatter_name = (
            extract_virtual_skill_frontmatter_name(tree, "")
            if "" in discovered_roots
            else None
        )
        root_logical_name = frontmatter_name or repo_fallback_name or "repo"

        labeled_all = _disambiguate_virtual_skill_labels(discovered_roots, root_label=root_logical_name)
        if skill_name:
            filtered = [
                (pfx, lbl)
                for pfx, lbl in labeled_all
                if (
                    lbl == skill_name
                    or (pfx != "" and pfx.rsplit("/", 1)[-1] == skill_name)
                    or (pfx == "" and repo_fallback_name and repo_fallback_name == skill_name)
                )
            ]
            if not filtered:
                avail = ", ".join(lbl for _, lbl in labeled_all) or "(none)"
                raise SafeAddError(f"Skill `{skill_name}` not found in source. Available: {avail}")
            labeled_prefixes = _disambiguate_virtual_skill_labels(
                [pfx for pfx, _ in filtered],
                root_label=root_logical_name,
            )
        else:
            labeled_prefixes = labeled_all

        if not labeled_prefixes:
            raise SafeAddError("No SKILL.md found in fetched source.")

        blob_report = scan_blob_tree(
            scan_files,
            tree.symlinks,
            skill_name=root_logical_name,
            include_tests=True,
            discover_skills=True,
            include_plugin_root=True,
            skill_roots_filter=[pfx for pfx, _ in labeled_prefixes],
            skill_labels={pfx: lbl for pfx, lbl in labeled_prefixes},
            oversized_files=scan_oversized,
            path_label=normalized,
        )

        scans: list[dict[str, Any]] = list(blob_report.get("scans") or [])
        skill_scan_map: dict[str, dict[str, Any]] = {
            str(rep.get("skill_root", "")): rep
            for rep in (blob_report.get("skill_reports") or [])
        }
        allowed_grades = {"PASS", "REVIEW"} if allow_review else {"PASS"}
        blocked = [res for res in scans if res.get("grade") not in allowed_grades]

        if blocked:
            return {
                "installed": False,
                "reason": "gate_blocked",
                "source": normalized,
                "commit_sha": commit_sha,
                "bare_git": True,
                "warnings": warnings,
                "scans": scans,
                "installed_paths": [],
                "lockfile": None,
            }

        read_only_enabled = not writable
        installed_paths: list[str] = []
        lockfile_path_str: str | None = None
        domain_diffs: dict[str, dict[str, Any]] = {}
        unapproved_domains: dict[str, list[str]] = {}
        host_hooks_info: dict[str, Any] | None = None

        planned_names = [(pfx, _sanitize_install_name(label)) for pfx, label in labeled_prefixes]

        if dry_run:
            if resolved_dest_root.exists() and not resolved_dest_root.is_symlink():
                existing_lock_data = _load_existing_lockfile_data(
                    resolved_dest_root.resolve(),
                    strict=False,
                    warnings=warnings,
                )
                domain_diffs, unapproved_domains = _evaluate_upgrade_domain_diffs(
                    existing_lock_data,
                    [(install_name, skill_scan_map.get(pfx)) for pfx, install_name in planned_names],
                )
        else:
            try:
                resolved_dest_root.mkdir(parents=True, exist_ok=True)
                dest_root_real = resolved_dest_root.resolve()
            except OSError as exc:
                raise SafeAddError(f"Failed to prepare destination root `{resolved_dest_root}`: {exc}") from exc

            existing_lock_data = _load_existing_lockfile_data(
                dest_root_real,
                strict=True,
                warnings=warnings,
            )

            planned_installs: list[tuple[str, Path]] = []
            seen_targets: set[str] = set()
            for pfx, install_name in planned_names:
                final_dir = resolved_dest_root / install_name
                if final_dir.is_symlink():
                    raise SafeAddError(f"Refusing to overwrite symlink destination: {final_dir}")
                final_real = final_dir.resolve()
                if final_real == dest_root_real or final_real.parent != dest_root_real:
                    raise SafeAddError(f"Refusing destination outside target root: {final_dir}")
                target_key = os.path.normcase(str(final_real)).lower()
                if target_key in seen_targets:
                    raise SafeAddError(
                        f"Conflicting destination directory `{install_name}` for multiple skills."
                    )
                seen_targets.add(target_key)
                if final_dir.exists() and not force:
                    raise SafeAddError(
                        f"Destination already exists: {final_dir}. Re-run with --force to overwrite."
                    )
                planned_installs.append((pfx, final_dir))

            domain_diffs, unapproved_domains = _evaluate_upgrade_domain_diffs(
                existing_lock_data,
                [(final_dir.name, skill_scan_map.get(pfx)) for pfx, final_dir in planned_installs],
            )
            if unapproved_domains and not approve_new_domains:
                return {
                    "installed": False,
                    "dry_run": False,
                    "reason": "egress_domain_drift",
                    "source": normalized,
                    "commit_sha": commit_sha,
                    "bare_git": True,
                    "read_only": read_only_enabled,
                    "warnings": warnings,
                    "scans": scans,
                    "domain_diffs": domain_diffs,
                    "unapproved_domains": unapproved_domains,
                    "installed_paths": [],
                    "lockfile": None,
                }

            captured_host_hooks, host_hooks_info = _prepare_host_hooks_for_install(
                dest_root_real,
                existing_lock_data=existing_lock_data,
                snapshot_host_hooks=snapshot_host_hooks,
                refresh_host_hooks=refresh_host_hooks,
                host_home=host_home,
                warnings=warnings,
            )

            lock_entries: dict[str, dict[str, Any]] = {}
            for pfx, final_dir in planned_installs:
                _install_planned_directory(
                    final_dir=final_dir,
                    dest_root_real=dest_root_real,
                    force=force,
                    read_only_enabled=read_only_enabled,
                    populate_stage=lambda stg, _pfx=pfx: materialize_bare_subtree(
                        tree,
                        _pfx,
                        stg,
                        timeout=clone_timeout,
                        env=env,
                    ),
                )
                try:
                    lock_entries[final_dir.name] = build_lockfile_entry(
                        final_dir,
                        source=normalized,
                        commit_sha=commit_sha,
                        read_only=read_only_enabled,
                        scan_report=skill_scan_map.get(pfx),
                    )
                except LockfileError as exc:
                    raise SafeAddError(f"Failed to compute lockfile entry for `{final_dir.name}`: {exc}") from exc
                installed_paths.append(str(final_dir))

            if lock_entries:
                try:
                    lock_path = update_lockfile(
                        dest_root_real,
                        lock_entries,
                        host_hooks=captured_host_hooks,
                        refresh_host_hooks=refresh_host_hooks,
                    )
                    lockfile_path_str = str(lock_path)
                except (LockfileError, OSError) as exc:
                    raise SafeAddError(f"Failed to write `{LOCKFILE_NAME}`: {exc}") from exc

        res_payload: dict[str, Any] = {
            "installed": not dry_run,
            "dry_run": dry_run,
            "reason": "approved",
            "source": normalized,
            "commit_sha": commit_sha,
            "bare_git": True,
            "read_only": read_only_enabled,
            "warnings": warnings,
            "scans": scans,
            "installed_paths": installed_paths,
            "lockfile": lockfile_path_str,
        }
        if domain_diffs:
            res_payload["domain_diffs"] = domain_diffs
        if unapproved_domains:
            res_payload["unapproved_domains"] = unapproved_domains
        if host_hooks_info is not None:
            res_payload["host_hooks_snapshot"] = host_hooks_info
        return res_payload


def safe_add(
    source: str,
    *,
    dest_root: Path | None = None,
    target_agent: str = "agents",
    skill_name: str | None = None,
    allow_review: bool = False,
    force: bool = False,
    dry_run: bool = False,
    writable: bool = False,
    use_bare: bool = True,
    approve_new_domains: bool = False,
    snapshot_host_hooks: bool = True,
    refresh_host_hooks: bool = False,
    host_home: Path | None = None,
    clone_timeout: float = 120.0,
) -> dict[str, Any]:
    """Fetch `source` into isolation, scan read-only, and install only if it passes gate."""
    kind, normalized, warnings = normalize_source(source)

    if dest_root is None:
        rel_dest = TARGET_DEST_MAP.get(target_agent)
        if rel_dest is None:
            raise SafeAddError(f"Unknown target agent `{target_agent}`. Choose from: {', '.join(sorted(TARGET_DEST_MAP))}")
        base_home = host_home.expanduser() if host_home is not None else Path.home()
        resolved_dest_root = base_home / rel_dest
    else:
        resolved_dest_root = dest_root.expanduser()

    if kind == "git" and use_bare:
        return _safe_add_bare_git(
            normalized,
            warnings=warnings,
            resolved_dest_root=resolved_dest_root,
            skill_name=skill_name,
            allow_review=allow_review,
            force=force,
            dry_run=dry_run,
            writable=writable,
            approve_new_domains=approve_new_domains,
            snapshot_host_hooks=snapshot_host_hooks,
            refresh_host_hooks=refresh_host_hooks,
            host_home=host_home,
            clone_timeout=clone_timeout,
        )

    commit_sha: str | None = None
    used_bare = False

    with tempfile.TemporaryDirectory(prefix="skillvet-stage-") as tmp:
        staging = Path(tmp) / "repo"
        if kind == "local":
            # Copy local tree without executing any hooks; scan will catch symlink escapes cleanly.
            src_path = Path(normalized)
            try:
                shutil.copytree(
                    src_path,
                    staging,
                    symlinks=True,
                    ignore=shutil.ignore_patterns(".git"),
                    copy_function=_clone_or_copy2,
                )
            except (shutil.Error, OSError) as exc:
                raise SafeAddError(f"Failed to stage local source `{src_path}`: {exc}") from exc
        else:
            cmd = build_isolated_git_clone_cmd(normalized, staging)
            env = _build_isolated_git_env()
            returncode, stdout, stderr = _run_isolated_git_clone(cmd, env=env, timeout=clone_timeout)
            if returncode != 0:
                err = (stderr or stdout).strip()[:400]
                raise SafeAddError(f"Isolated git clone failed (exit {returncode}): {err}")
            _check_cloned_git_config_safe(staging)
            try:
                commit_sha = rev_parse_head(staging / ".git", env=env)
            except BareGitError:
                commit_sha = None

        skill_roots = discover_skill_roots(staging)
        _ensure_skill_roots_within_staging(skill_roots, staging)
        staging_real = staging.resolve()
        skill_roots = [sr for sr in skill_roots if _has_skill_md(sr, staging_real)]
        if not skill_roots:
            raise SafeAddError("No SKILL.md found in fetched source.")

        repo_fallback_name = _derive_source_repo_name(kind, normalized)
        frontmatter_name = _extract_skill_frontmatter_name(staging) if staging in skill_roots else None
        root_logical_name = frontmatter_name or repo_fallback_name or "repo"

        labeled_all = _disambiguate_skill_labels(skill_roots, staging, root_label=root_logical_name)
        if skill_name:
            filtered = [
                (sr, lbl)
                for sr, lbl in labeled_all
                if (
                    lbl == skill_name
                    or (sr != staging and sr.name == skill_name)
                    or (sr == staging and repo_fallback_name and repo_fallback_name == skill_name)
                )
            ]
            if not filtered:
                avail = ", ".join(lbl for _, lbl in labeled_all) or "(none)"
                raise SafeAddError(f"Skill `{skill_name}` not found in source. Available: {avail}")
            labeled_roots = _disambiguate_skill_labels(
                [sr for sr, _ in filtered],
                staging,
                root_label=root_logical_name,
            )
        else:
            labeled_roots = labeled_all

        if not labeled_roots:
            raise SafeAddError("No SKILL.md found in fetched source.")

        scans: list[dict[str, Any]] = []
        skill_scan_map: dict[Path, dict[str, Any]] = {}
        blocked: list[dict[str, Any]] = []
        allowed_grades = {"PASS", "REVIEW"} if allow_review else {"PASS"}

        scan_dirs_fn = getattr(_scanner_mod, "scan_directories", None)
        if len(labeled_roots) > 1 and scan_dirs_fn is not None and scan_directory is _scanner_mod.scan_directory:
            batch_scans = scan_dirs_fn(labeled_roots, include_tests=True)
            for (sr, _label), res in zip(labeled_roots, batch_scans):
                scans.append(res)
                skill_scan_map[sr] = res
                if res["grade"] not in allowed_grades:
                    blocked.append(res)
        else:
            for sr, label in labeled_roots:
                # Always scan with include_tests=True so trojans cannot hide inside `tests/` or `fixtures/`.
                res = scan_directory(sr, repo_label=label, include_tests=True)
                scans.append(res)
                skill_scan_map[sr] = res
                if res["grade"] not in allowed_grades:
                    blocked.append(res)

        # Also inspect plugin-root manifests, `hooks/` definitions, and hook scripts outside `skills/*`
        plugin_root_res = scan_plugin_root(
            staging,
            skill_roots,
            repo_label="<plugin-root>",
            include_tests=True,
        )
        if plugin_root_res is not None:
            scans.append(plugin_root_res)
            if plugin_root_res["grade"] not in allowed_grades:
                blocked.append(plugin_root_res)

        if blocked:
            return {
                "installed": False,
                "reason": "gate_blocked",
                "source": normalized,
                "commit_sha": commit_sha,
                "bare_git": used_bare,
                "warnings": warnings,
                "scans": scans,
                "installed_paths": [],
                "lockfile": None,
            }

        installed_paths: list[str] = []
        lockfile_path_str: str | None = None
        read_only_enabled = not writable
        domain_diffs: dict[str, dict[str, Any]] = {}
        unapproved_domains: dict[str, list[str]] = {}
        host_hooks_info: dict[str, Any] | None = None

        if dry_run:
            if resolved_dest_root.exists() and not resolved_dest_root.is_symlink():
                existing_lock_data = _load_existing_lockfile_data(
                    resolved_dest_root.resolve(),
                    strict=False,
                    warnings=warnings,
                )
                domain_diffs, unapproved_domains = _evaluate_upgrade_domain_diffs(
                    existing_lock_data,
                    [(_sanitize_install_name(label), skill_scan_map.get(sr)) for sr, label in labeled_roots],
                )
        else:
            # Validate all destination names and source trees ONCE upfront before mutating target directories.
            planned_names: list[tuple[Path, str, _ValidatedTree]] = []
            for sr, label in labeled_roots:
                # Derive clean single-segment directory name (preserving disambiguation and dots like `next.js-helper`)
                tree_info = _inspect_copy_source_tree(sr, boundary_root=staging)
                planned_names.append((sr, _sanitize_install_name(label), tree_info))

            try:
                resolved_dest_root.mkdir(parents=True, exist_ok=True)
                dest_root_real = resolved_dest_root.resolve()
            except OSError as exc:
                raise SafeAddError(f"Failed to prepare destination root `{resolved_dest_root}`: {exc}") from exc

            # Fail closed if an existing `.skillvet-lock.json` is corrupt or a symlink before mutating disk.
            existing_lock_data = _load_existing_lockfile_data(
                dest_root_real,
                strict=True,
                warnings=warnings,
            )

            planned_installs: list[tuple[Path, Path, _ValidatedTree]] = []
            seen_targets: set[str] = set()
            for sr, install_name, tree_info in planned_names:
                final_dir = resolved_dest_root / install_name
                if final_dir.is_symlink():
                    raise SafeAddError(f"Refusing to overwrite symlink destination: {final_dir}")
                final_real = final_dir.resolve()
                if final_real == dest_root_real or final_real.parent != dest_root_real:
                    raise SafeAddError(f"Refusing destination outside target root: {final_dir}")
                target_key = os.path.normcase(str(final_real)).lower()
                if target_key in seen_targets:
                    raise SafeAddError(
                        f"Conflicting destination directory `{install_name}` for multiple skills."
                    )
                seen_targets.add(target_key)
                if final_dir.exists() and not force:
                    raise SafeAddError(
                        f"Destination already exists: {final_dir}. Re-run with --force to overwrite."
                    )
                planned_installs.append((sr, final_dir, tree_info))

            domain_diffs, unapproved_domains = _evaluate_upgrade_domain_diffs(
                existing_lock_data,
                [(final_dir.name, skill_scan_map.get(sr)) for sr, final_dir, _ in planned_installs],
            )
            if unapproved_domains and not approve_new_domains:
                return {
                    "installed": False,
                    "dry_run": False,
                    "reason": "egress_domain_drift",
                    "source": normalized,
                    "commit_sha": commit_sha,
                    "bare_git": used_bare,
                    "read_only": read_only_enabled,
                    "warnings": warnings,
                    "scans": scans,
                    "domain_diffs": domain_diffs,
                    "unapproved_domains": unapproved_domains,
                    "installed_paths": [],
                    "lockfile": None,
                }

            captured_host_hooks, host_hooks_info = _prepare_host_hooks_for_install(
                dest_root_real,
                existing_lock_data=existing_lock_data,
                snapshot_host_hooks=snapshot_host_hooks,
                refresh_host_hooks=refresh_host_hooks,
                host_home=host_home,
                warnings=warnings,
            )

            # Only allow destructive same-FS move from staging when skill trees do not overlap one another.
            all_src_reals = [ti.src_real for _, _, ti in planned_installs]
            overlapping_indices: set[int] = set()
            for idx_a, real_a in enumerate(all_src_reals):
                for idx_b, real_b in enumerate(all_src_reals):
                    if idx_a == idx_b:
                        continue
                    try:
                        real_b.relative_to(real_a)
                        overlapping_indices.add(idx_a)
                        overlapping_indices.add(idx_b)
                    except ValueError:
                        pass

            lock_entries: dict[str, dict[str, Any]] = {}
            for idx_inst, (sr, final_dir, tree_info) in enumerate(planned_installs):
                can_move_from_staging = idx_inst not in overlapping_indices
                _install_planned_directory(
                    final_dir=final_dir,
                    dest_root_real=dest_root_real,
                    force=force,
                    read_only_enabled=read_only_enabled,
                    populate_stage=lambda stg, _sr=sr, _ti=tree_info, _mv=can_move_from_staging: _copy_tree_safely(
                        _sr,
                        stg,
                        boundary_root=staging,
                        _validated=_ti,
                        allow_move=_mv,
                    ),
                )
                try:
                    lock_entries[final_dir.name] = build_lockfile_entry(
                        final_dir,
                        source=normalized,
                        commit_sha=commit_sha,
                        read_only=read_only_enabled,
                        scan_report=skill_scan_map.get(sr),
                    )
                except LockfileError as exc:
                    raise SafeAddError(f"Failed to compute lockfile entry for `{final_dir.name}`: {exc}") from exc
                installed_paths.append(str(final_dir))

            if lock_entries:
                try:
                    lock_path = update_lockfile(
                        dest_root_real,
                        lock_entries,
                        host_hooks=captured_host_hooks,
                        refresh_host_hooks=refresh_host_hooks,
                    )
                    lockfile_path_str = str(lock_path)
                except (LockfileError, OSError) as exc:
                    raise SafeAddError(f"Failed to write `{LOCKFILE_NAME}`: {exc}") from exc

        res_payload = {
            "installed": not dry_run,
            "dry_run": dry_run,
            "reason": "approved",
            "source": normalized,
            "commit_sha": commit_sha,
            "bare_git": used_bare,
            "read_only": read_only_enabled,
            "warnings": warnings,
            "scans": scans,
            "installed_paths": installed_paths,
            "lockfile": lockfile_path_str,
        }
        if domain_diffs:
            res_payload["domain_diffs"] = domain_diffs
        if unapproved_domains:
            res_payload["unapproved_domains"] = unapproved_domains
        if host_hooks_info is not None:
            res_payload["host_hooks_snapshot"] = host_hooks_info
        return res_payload
