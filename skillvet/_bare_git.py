"""Bare Git streaming pre-gate: zero working-tree disk materialization until scan passes.

Clones remote Git repositories with `git clone --bare --depth=1 --no-recurse-submodules`
under full fail-closed isolation (hooks/fsmonitor/filters/redirects/unsafe-protocols disabled,
dedicated process group with guaranteed teardown on timeout/interrupt).

Tree entries and blob contents (including `120000` symlink targets) are streamed directly
from Git packfiles via `git ls-tree -r -l -z` and `git cat-file --batch` with strict
per-file, total-byte, and entry-count caps so malicious giant blobs cannot exhaust memory.

When `--dry-run` is requested or the security gate rejects a repository, ZERO untrusted
working-tree files or symlinks are ever written to disk. Only approved skill subtrees are
materialized from the verified blobs into a staging directory.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import threading
import time
from typing import Any, BinaryIO, Optional, Sequence
from urllib.parse import urlparse

from ._fs_boundary import (
    DEFAULT_MAX_SYMLINK_HOPS,
    check_contained_symlink,
    is_absolute_link_target,
)

DEFAULT_MAX_FILE_BYTES = 2 * 1024 * 1024  # 2 MiB (above scanner's 1 MiB limit so oversize rules fire natively)
DEFAULT_MAX_TOTAL_BYTES = 64 * 1024 * 1024  # 64 MiB total in-memory streaming budget
DEFAULT_MAX_FILES = 10_000  # Max tree entries per bare repo
DEFAULT_MAX_SYMLINK_BYTES = 4096
DEFAULT_OVERSIZE_HEAD_BYTES = 4096
DEFAULT_CLONE_TIMEOUT = 120.0
DEFAULT_STREAM_TIMEOUT = 60.0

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
_FORBIDDEN_CONFIG_KEYS = (
    "uploadpack",
    "receivepack",
    "gitproxy",
    "sshcommand",
    "fsmonitor",
    "smudge",
    "clean",
    "process",
    "hookspath",
    "templatedir",
)
_WIN_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")
_FRONTMATTER_NAME_RE = re.compile(r"^name\s*:\s*(.+?)\s*$")
_HEX_SHA_RE = re.compile(r"^[0-9a-fA-F]{40,64}$")

# Keep in sync with scanner.SKIP_DIRS for virtual skill root discovery
_VIRTUAL_SKIP_DIRS = frozenset({
    ".git",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".venv",
    "venv",
    "dist",
    "build",
    ".next",
    ".nuxt",
    ".turbo",
    "target",
    "node_modules",
})
_VIRTUAL_ALLOWED_DOT_DIRS = frozenset({
    ".curated",
    ".system",
    ".agents",
    ".claude",
    ".cursor",
    ".codex",
    ".opencode",
})


class BareGitError(RuntimeError):
    """Raised when fail-closed bare git cloning, streaming, or materialization fails."""


class BareGitLimitError(BareGitError):
    """Raised when a bare git tree exceeds memory/file-count safety limits."""


@dataclass(frozen=True)
class BareGitEntry:
    """Single tree entry parsed from `git ls-tree -r -l -z`."""

    path: str
    mode: str
    obj_type: str
    sha: str
    size: Optional[int]


@dataclass(frozen=True)
class VirtualSymlinkCheck:
    """Result of pure in-memory component-by-component symlink containment analysis."""

    contained: bool
    escaped: bool
    is_loop: bool
    raw_target: str
    resolved_rel_path: Optional[str]
    reason: str


@dataclass
class BareGitTree:
    """In-memory view of a bare Git repository's HEAD tree without working-tree checkout."""

    bare_dir: Path
    commit_sha: str
    entries: list[BareGitEntry]
    files: dict[str, bytes]
    file_modes: dict[str, str]
    symlinks: dict[str, str]
    oversized_files: dict[str, tuple[str, int, bytes]] = field(default_factory=dict)
    gitlinks: list[str] = field(default_factory=list)
    total_bytes_loaded: int = 0


def build_isolated_git_env(base_env: Optional[dict[str, str]] = None) -> dict[str, str]:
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


def build_isolated_git_base_cmd(*, allow_http: bool = False) -> list[str]:
    """Return the fail-closed `git -c ...` prefix disabling hooks, filters, redirects, and unsafe protocols."""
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
    if allow_http:
        cmd.extend(["-c", "protocol.http.allow=always"])
    cmd.extend([
        "-c", "protocol.file.allow=never",
        "-c", "protocol.ext.allow=never",
        "-c", "core.sshCommand=ssh",
        "-c", "filter.lfs.clean=",
        "-c", "filter.lfs.smudge=",
        "-c", "filter.lfs.process=",
        "-c", "filter.lfs.required=false",
    ])
    return cmd


def build_bare_git_clone_cmd(url: str, dest: Path) -> list[str]:
    """Build a fail-closed `git clone --bare --depth 1` command."""
    try:
        scheme = urlparse(url).scheme.lower()
    except ValueError as exc:
        raise BareGitError(f"Malformed git source URL `{url}`: {exc}") from exc
    cmd = build_isolated_git_base_cmd(allow_http=(scheme == "http"))
    cmd.extend([
        "clone",
        "--bare",
        "--depth", "1",
        "--no-recurse-submodules",
        "--",
        url,
        str(dest),
    ])
    return cmd


def _terminate_process_group(proc: subprocess.Popen[Any], pgid: Optional[int]) -> None:
    """Terminate a child process and its entire process group so git helpers are never orphaned."""
    if os.name == "posix" and pgid is not None:
        try:
            os.killpg(pgid, signal.SIGTERM)
        except (ProcessLookupError, OSError):
            pass
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            pass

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


def _popen_isolated(
    cmd: Sequence[str],
    *,
    env: dict[str, str],
    stdin: Any = subprocess.DEVNULL,
    stdout: Any = subprocess.PIPE,
    stderr: Any = subprocess.PIPE,
    text: bool = False,
) -> tuple[subprocess.Popen[Any], Optional[int]]:
    popen_kwargs: dict[str, Any] = {
        "stdin": stdin,
        "stdout": stdout,
        "stderr": stderr,
        "text": text,
        "env": env,
    }
    if os.name == "posix":
        popen_kwargs["start_new_session"] = True
    elif hasattr(subprocess, "CREATE_NEW_PROCESS_GROUP"):
        popen_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP

    try:
        proc = subprocess.Popen(list(cmd), **popen_kwargs)
    except FileNotFoundError as exc:
        raise BareGitError(f"Required executable `{cmd[0]}` not found on PATH: {exc}") from exc
    except OSError as exc:
        raise BareGitError(f"Failed to execute isolated git command: {exc}") from exc
    pgid = proc.pid if os.name == "posix" else None
    return proc, pgid


def _run_isolated_git_bytes(
    cmd: Sequence[str],
    *,
    env: dict[str, str],
    timeout: float = DEFAULT_STREAM_TIMEOUT,
    action_label: str = "git command",
) -> tuple[int, bytes, bytes]:
    """Run an isolated git command returning `(returncode, stdout_bytes, stderr_bytes)`."""
    proc, pgid = _popen_isolated(cmd, env=env, text=False)
    completed_cleanly = False
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
        completed_cleanly = True
        return proc.returncode, stdout or b"", stderr or b""
    except subprocess.TimeoutExpired as exc:
        _terminate_process_group(proc, pgid)
        try:
            proc.communicate(timeout=2)
        except (subprocess.TimeoutExpired, OSError):
            pass
        raise BareGitError(f"Isolated {action_label} timed out after {int(timeout)}s.") from exc
    except BaseException:
        _terminate_process_group(proc, pgid)
        raise
    finally:
        if not completed_cleanly and proc.poll() is None:
            _terminate_process_group(proc, pgid)
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass


def check_bare_git_config_safe(bare_dir: Path) -> None:
    """Fail closed if a bare repository's `config` file contains forbidden execution keys."""
    cfg = bare_dir / "config"
    if not cfg.is_file():
        return
    try:
        txt = cfg.read_text(encoding="utf-8", errors="ignore").lower()
    except OSError as exc:
        raise BareGitError(f"Failed to read bare repository config: {exc}") from exc
    for forbidden in _FORBIDDEN_CONFIG_KEYS:
        if re.search(rf"^\s*{forbidden}\s*=", txt, re.M):
            raise BareGitError(f"Bare repository config contains forbidden key `{forbidden}`.")


def clone_bare_repo(
    url: str,
    bare_dir: Path,
    *,
    timeout: float = DEFAULT_CLONE_TIMEOUT,
    env: Optional[dict[str, str]] = None,
) -> Path:
    """Clone a remote repository into `bare_dir` with `--bare --depth 1` and full isolation."""
    iso_env = build_isolated_git_env() if env is None else env
    cmd = build_bare_git_clone_cmd(url, bare_dir)
    rc, stdout, stderr = _run_isolated_git_bytes(
        cmd,
        env=iso_env,
        timeout=timeout,
        action_label="bare git clone",
    )
    if rc != 0:
        err_raw = stderr or stdout
        err = err_raw.decode("utf-8", errors="replace").strip()[:400]
        raise BareGitError(f"Isolated bare git clone failed (exit {rc}): {err}")
    check_bare_git_config_safe(bare_dir)
    return bare_dir


def rev_parse_head(
    bare_dir: Path,
    *,
    ref: str = "HEAD",
    timeout: float = 15.0,
    env: Optional[dict[str, str]] = None,
) -> str:
    """Return the exact resolved commit SHA for `ref` inside `bare_dir`."""
    iso_env = build_isolated_git_env() if env is None else env
    cmd = build_isolated_git_base_cmd() + [
        "--git-dir", str(bare_dir),
        "rev-parse", "--verify", f"{ref}^{{commit}}",
    ]
    rc, stdout, stderr = _run_isolated_git_bytes(
        cmd,
        env=iso_env,
        timeout=timeout,
        action_label="git rev-parse",
    )
    if rc != 0:
        err = (stderr or stdout).decode("utf-8", errors="replace").strip()[:300]
        raise BareGitError(f"Failed to resolve commit `{ref}` in bare repository (empty or corrupt repo?): {err}")
    sha = stdout.decode("ascii", errors="replace").strip()
    if not _HEX_SHA_RE.match(sha):
        raise BareGitError(f"Unexpected commit SHA returned by git rev-parse: {sha!r}")
    return sha


def _validate_git_tree_path(raw_path: str) -> str:
    """Validate and normalize a POSIX path from `git ls-tree`, rejecting traversal or `.git` segments."""
    if not raw_path or "\x00" in raw_path:
        raise BareGitError(f"Refusing empty or NUL-containing path in git tree: {raw_path!r}")
    if raw_path.startswith(("/", "\\")) or "\\" in raw_path or _WIN_DRIVE_PREFIX_RE.match(raw_path):
        raise BareGitError(f"Refusing absolute or backslash path in git tree: {raw_path!r}")
    parts = raw_path.split("/")
    for part in parts:
        if part in ("", ".", ".."):
            raise BareGitError(f"Refusing unsafe traversal segment in git tree path: {raw_path!r}")
        if part.lower() == ".git":
            raise BareGitError(f"Refusing `.git` path entry inside repository tree: {raw_path!r}")
    return raw_path


def parse_ls_tree_z(raw_output: bytes, *, max_files: int = DEFAULT_MAX_FILES) -> list[BareGitEntry]:
    """Parse NUL-delimited output from `git ls-tree -r -l -z` (or `git ls-tree -r -z`)."""
    if not raw_output:
        return []
    entries: list[BareGitEntry] = []
    seen_paths: set[str] = set()
    records = raw_output.split(b"\x00")
    for rec in records:
        if not rec:
            continue
        if len(entries) >= max_files:
            raise BareGitLimitError(
                f"Bare git tree exceeds maximum allowed entry count ({max_files})."
            )
        meta_bytes, sep, path_bytes = rec.partition(b"\t")
        if not sep:
            raise BareGitError(f"Malformed git ls-tree record (missing tab): {rec[:80]!r}")
        try:
            meta_parts = meta_bytes.decode("ascii").split()
        except UnicodeDecodeError as exc:
            raise BareGitError(f"Non-ASCII metadata in git ls-tree record: {exc}") from exc
        if len(meta_parts) == 4:
            mode, obj_type, sha, size_tok = meta_parts
            if size_tok == "-":
                size: Optional[int] = None
            else:
                try:
                    size = int(size_tok)
                    if size < 0:
                        raise ValueError("negative size")
                except ValueError as exc:
                    raise BareGitError(f"Invalid size in git ls-tree record: {size_tok!r}") from exc
        elif len(meta_parts) == 3:
            mode, obj_type, sha = meta_parts
            size = None
        else:
            raise BareGitError(f"Unexpected git ls-tree metadata columns: {meta_parts!r}")

        if not _HEX_SHA_RE.match(sha):
            raise BareGitError(f"Invalid object SHA in git ls-tree: {sha!r}")

        try:
            rel_path = path_bytes.decode("utf-8")
        except UnicodeDecodeError:
            rel_path = path_bytes.decode("utf-8", errors="replace")
        rel_path = _validate_git_tree_path(rel_path)

        if rel_path in seen_paths:
            raise BareGitError(f"Duplicate path entry in git tree: {rel_path!r}")
        seen_paths.add(rel_path)
        entries.append(BareGitEntry(path=rel_path, mode=mode, obj_type=obj_type, sha=sha, size=size))
    return entries


def _read_exact(stream: BinaryIO, n: int) -> bytes:
    """Read exactly `n` bytes from `stream` or raise BareGitError on premature EOF."""
    if n == 0:
        return b""
    chunks: list[bytes] = []
    remaining = n
    while remaining > 0:
        chunk = stream.read(min(remaining, 65536))
        if not chunk:
            raise BareGitError(f"Unexpected EOF from git cat-file (missing {remaining} bytes).")
        chunks.append(chunk)
        remaining -= len(chunk)
    return chunks[0] if len(chunks) == 1 else b"".join(chunks)


def _stream_blobs_batch(
    bare_dir: Path,
    shas: Sequence[str],
    *,
    env: dict[str, str],
    max_file_bytes: int,
    max_total_bytes: int,
    timeout: float,
) -> dict[str, bytes]:
    """Stream unique blob objects via one `git cat-file --batch` process with bounded RAM & deadlock prevention."""
    if not shas:
        return {}

    unique_shas: list[str] = list(dict.fromkeys(shas))
    cmd = build_isolated_git_base_cmd() + [
        "--git-dir", str(bare_dir),
        "cat-file", "--batch",
    ]
    proc, pgid = _popen_isolated(
        cmd,
        env=env,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=False,
    )
    assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None

    timed_out = threading.Event()

    def _on_timeout() -> None:
        timed_out.set()
        _terminate_process_group(proc, pgid)

    timer = threading.Timer(timeout, _on_timeout)
    timer.daemon = True
    timer.start()

    writer_error: list[BaseException] = []

    def _feed_stdin() -> None:
        try:
            payload = ("\n".join(unique_shas) + "\n").encode("ascii")
            view = memoryview(payload)
            offset = 0
            while offset < len(view):
                chunk = view[offset:offset + 32768]
                proc.stdin.write(chunk)
                offset += len(chunk)
            proc.stdin.flush()
        except (BrokenPipeError, OSError):
            # Reader may have aborted early on limit/error.
            pass
        except BaseException as exc:
            writer_error.append(exc)
        finally:
            try:
                proc.stdin.close()
            except OSError:
                pass

    writer = threading.Thread(target=_feed_stdin, daemon=True)
    writer.start()

    blobs: dict[str, bytes] = {}
    total_loaded = 0
    completed_cleanly = False
    try:
        for expected_sha in unique_shas:
            header_line = proc.stdout.readline()
            if timed_out.is_set():
                raise BareGitError(f"git cat-file --batch timed out after {int(timeout)}s.")
            if not header_line:
                err_tail = proc.stderr.read(400).decode("utf-8", errors="replace").strip()
                raise BareGitError(
                    f"git cat-file --batch terminated unexpectedly while reading {expected_sha}: {err_tail}"
                )
            header_text = header_line.decode("ascii", errors="replace").rstrip("\r\n")
            parts = header_text.split()
            if len(parts) == 2 and parts[1] == "missing":
                raise BareGitError(f"Git object missing from bare repository: {expected_sha}")
            if len(parts) != 3:
                raise BareGitError(f"Unexpected git cat-file --batch header: {header_text!r}")
            got_sha, obj_type, size_str = parts
            if got_sha != expected_sha or obj_type != "blob":
                raise BareGitError(
                    f"Unexpected object from git cat-file --batch: expected blob {expected_sha}, got {obj_type} {got_sha}"
                )
            try:
                obj_size = int(size_str)
                if obj_size < 0:
                    raise ValueError("negative size")
            except ValueError as exc:
                raise BareGitError(f"Invalid blob size in git cat-file header: {size_str!r}") from exc

            if obj_size > max_file_bytes:
                raise BareGitLimitError(
                    f"Blob {got_sha} ({obj_size} bytes) exceeds per-file limit ({max_file_bytes} bytes)."
                )
            if total_loaded + obj_size > max_total_bytes:
                raise BareGitLimitError(
                    f"Bare git streaming exceeded total in-memory cap ({max_total_bytes} bytes)."
                )

            data = _read_exact(proc.stdout, obj_size)
            trailing = _read_exact(proc.stdout, 1)
            if trailing != b"\n":
                raise BareGitError(f"Malformed git cat-file --batch framing after blob {got_sha}.")
            blobs[got_sha] = data
            total_loaded += obj_size

        writer.join(timeout=5.0)
        if writer_error:
            raise BareGitError(f"Failed feeding git cat-file --batch stdin: {writer_error[0]}")
        stderr_data = proc.stderr.read(4096)
        rc = proc.wait(timeout=10.0)
        if timed_out.is_set():
            raise BareGitError(f"git cat-file --batch timed out after {int(timeout)}s.")
        if rc != 0:
            err = stderr_data.decode("utf-8", errors="replace").strip()[:300]
            raise BareGitError(f"git cat-file --batch failed (exit {rc}): {err}")
        completed_cleanly = True
        return blobs
    except BaseException:
        _terminate_process_group(proc, pgid)
        raise
    finally:
        timer.cancel()
        if not completed_cleanly and proc.poll() is None:
            _terminate_process_group(proc, pgid)
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
        writer.join(timeout=1.0)


def _read_blob_head(
    bare_dir: Path,
    sha: str,
    *,
    env: dict[str, str],
    max_bytes: int = DEFAULT_OVERSIZE_HEAD_BYTES,
    timeout: float = 15.0,
) -> bytes:
    """Read at most `max_bytes` from an oversized blob without loading the full object into memory."""
    cmd = build_isolated_git_base_cmd() + [
        "--git-dir", str(bare_dir),
        "cat-file", "blob", sha,
    ]
    proc, pgid = _popen_isolated(cmd, env=env, text=False)
    assert proc.stdout is not None
    timer = threading.Timer(timeout, lambda: _terminate_process_group(proc, pgid))
    timer.daemon = True
    timer.start()
    try:
        head = proc.stdout.read(max_bytes)
        return head or b""
    finally:
        timer.cancel()
        _terminate_process_group(proc, pgid)
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass


def _stream_blob_to_file(
    bare_dir: Path,
    sha: str,
    dst_path: Path,
    *,
    expected_size: int,
    env: dict[str, str],
    timeout: float = DEFAULT_STREAM_TIMEOUT,
) -> None:
    """Stream a verified oversized blob from bare git directly to `dst_path` in bounded 64 KiB chunks."""
    cmd = build_isolated_git_base_cmd() + [
        "--git-dir", str(bare_dir),
        "cat-file", "blob", sha,
    ]
    proc, pgid = _popen_isolated(cmd, env=env, text=False)
    assert proc.stdout is not None and proc.stderr is not None
    timed_out = threading.Event()

    def _on_timeout() -> None:
        timed_out.set()
        _terminate_process_group(proc, pgid)

    timer = threading.Timer(timeout, _on_timeout)
    timer.daemon = True
    timer.start()
    written = 0
    completed_cleanly = False
    try:
        with dst_path.open("wb") as out:
            while True:
                chunk = proc.stdout.read(65536)
                if not chunk:
                    break
                written += len(chunk)
                if written > expected_size:
                    raise BareGitLimitError(
                        f"Streamed blob {sha} exceeded expected size ({expected_size} bytes)."
                    )
                out.write(chunk)
        stderr_data = proc.stderr.read(4096)
        rc = proc.wait(timeout=10.0)
        if timed_out.is_set():
            raise BareGitError(f"Streaming blob {sha} timed out after {int(timeout)}s.")
        if rc != 0:
            err = stderr_data.decode("utf-8", errors="replace").strip()[:300]
            raise BareGitError(f"Failed to stream blob {sha} (exit {rc}): {err}")
        if written != expected_size:
            raise BareGitError(
                f"Blob {sha} size mismatch during materialization: expected {expected_size}, got {written}."
            )
        completed_cleanly = True
    except BaseException:
        _terminate_process_group(proc, pgid)
        try:
            dst_path.unlink()
        except OSError:
            pass
        raise
    finally:
        timer.cancel()
        if not completed_cleanly and proc.poll() is None:
            _terminate_process_group(proc, pgid)
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass


def read_bare_tree(
    bare_dir: Path,
    *,
    ref: str = "HEAD",
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
    max_files: int = DEFAULT_MAX_FILES,
    timeout: float = DEFAULT_STREAM_TIMEOUT,
    env: Optional[dict[str, str]] = None,
) -> BareGitTree:
    """Inspect `ref` inside a bare git repo and stream file blobs + symlinks purely in memory."""
    check_bare_git_config_safe(bare_dir)
    iso_env = build_isolated_git_env() if env is None else env
    commit_sha = rev_parse_head(bare_dir, ref=ref, timeout=min(timeout, 30.0), env=iso_env)

    ls_cmd = build_isolated_git_base_cmd() + [
        "--git-dir", str(bare_dir),
        "ls-tree", "-r", "-l", "-z", commit_sha,
    ]
    rc, ls_stdout, ls_stderr = _run_isolated_git_bytes(
        ls_cmd,
        env=iso_env,
        timeout=min(timeout, 30.0),
        action_label="git ls-tree",
    )
    if rc != 0:
        err = (ls_stderr or ls_stdout).decode("utf-8", errors="replace").strip()[:300]
        raise BareGitError(f"git ls-tree failed (exit {rc}): {err}")

    entries = parse_ls_tree_z(ls_stdout, max_files=max_files)

    regular_entries: list[BareGitEntry] = []
    symlink_entries: list[BareGitEntry] = []
    oversized_entries: list[BareGitEntry] = []
    gitlinks: list[str] = []
    shas_to_fetch: list[str] = []
    unique_sha_sizes: dict[str, int] = {}
    planned_unique_bytes = 0

    for entry in entries:
        if entry.mode == "120000" and entry.obj_type == "blob":
            if entry.size is not None and entry.size > DEFAULT_MAX_SYMLINK_BYTES:
                raise BareGitLimitError(
                    f"Symlink target `{entry.path}` ({entry.size} bytes) exceeds {DEFAULT_MAX_SYMLINK_BYTES}-byte cap."
                )
            symlink_entries.append(entry)
            shas_to_fetch.append(entry.sha)
            if entry.sha not in unique_sha_sizes and entry.size is not None:
                unique_sha_sizes[entry.sha] = entry.size
                planned_unique_bytes += entry.size
        elif entry.mode.startswith("100") and entry.obj_type == "blob":
            if entry.size is not None and entry.size > max_file_bytes:
                oversized_entries.append(entry)
                continue
            regular_entries.append(entry)
            shas_to_fetch.append(entry.sha)
            if entry.sha not in unique_sha_sizes and entry.size is not None:
                unique_sha_sizes[entry.sha] = entry.size
                planned_unique_bytes += entry.size
                if planned_unique_bytes > max_total_bytes:
                    raise BareGitLimitError(
                        f"Bare git repository exceeds total streaming cap ({max_total_bytes} bytes)."
                    )
        elif entry.mode == "160000" and entry.obj_type == "commit":
            gitlinks.append(entry.path)
        else:
            raise BareGitError(
                f"Unsupported git tree entry mode/type `{entry.mode} {entry.obj_type}` at `{entry.path}`."
            )

    blobs_by_sha = _stream_blobs_batch(
        bare_dir,
        shas_to_fetch,
        env=iso_env,
        max_file_bytes=max_file_bytes,
        max_total_bytes=max_total_bytes,
        timeout=timeout,
    )

    files: dict[str, bytes] = {}
    file_modes: dict[str, str] = {}
    for entry in regular_entries:
        files[entry.path] = blobs_by_sha[entry.sha]
        file_modes[entry.path] = entry.mode

    symlinks: dict[str, str] = {}
    for entry in symlink_entries:
        raw_link_bytes = blobs_by_sha[entry.sha]
        if len(raw_link_bytes) > DEFAULT_MAX_SYMLINK_BYTES:
            raise BareGitLimitError(
                f"Symlink target `{entry.path}` exceeds {DEFAULT_MAX_SYMLINK_BYTES}-byte cap."
            )
        if b"\x00" in raw_link_bytes:
            # Preserve NUL in decoded string so containment checks flag it explicitly.
            symlinks[entry.path] = raw_link_bytes.decode("latin-1")
        else:
            symlinks[entry.path] = raw_link_bytes.decode("utf-8", errors="replace")

    oversized_files: dict[str, tuple[str, int, bytes]] = {}
    for entry in oversized_entries:
        head_bytes = _read_blob_head(
            bare_dir,
            entry.sha,
            env=iso_env,
            max_bytes=DEFAULT_OVERSIZE_HEAD_BYTES,
            timeout=min(timeout, 15.0),
        )
        oversized_files[entry.path] = (entry.sha, int(entry.size or 0), head_bytes)
        file_modes[entry.path] = entry.mode

    total_bytes_loaded = sum(len(v) for v in blobs_by_sha.values())

    return BareGitTree(
        bare_dir=bare_dir,
        commit_sha=commit_sha,
        entries=entries,
        files=files,
        file_modes=file_modes,
        symlinks=symlinks,
        oversized_files=oversized_files,
        gitlinks=gitlinks,
        total_bytes_loaded=total_bytes_loaded,
    )


def validate_virtual_symlink(
    rel_link: str,
    symlinks: dict[str, str],
    *,
    max_hops: int = DEFAULT_MAX_SYMLINK_HOPS,
) -> VirtualSymlinkCheck:
    """Pure in-memory component-by-component symlink containment check mirroring `_fs_boundary`."""
    if "\x00" in rel_link:
        return VirtualSymlinkCheck(False, True, False, "", None, "null_byte")
    raw_target = symlinks.get(rel_link, "")
    if "\x00" in raw_target:
        return VirtualSymlinkCheck(False, True, False, raw_target, None, "null_byte")
    if is_absolute_link_target(raw_target):
        return VirtualSymlinkCheck(False, True, False, raw_target, None, "absolute")

    link_parts = [p for p in rel_link.split("/") if p]
    if not link_parts or any(p in (".", "..") for p in link_parts):
        return VirtualSymlinkCheck(False, True, False, raw_target, None, "parent_escape")

    cur_parts = link_parts[:-1]
    queue: deque[str] = deque(raw_target.replace("\\", "/").split("/"))
    hops = 1

    while queue:
        seg = queue.popleft()
        if seg in ("", "."):
            continue
        if seg == "..":
            if not cur_parts:
                reason = "lexical_escape" if hops == 1 else "chained_escape"
                return VirtualSymlinkCheck(False, True, False, raw_target, None, reason)
            cur_parts.pop()
            continue

        candidate_rel = "/".join(cur_parts + [seg])
        if candidate_rel in symlinks:
            hops += 1
            if hops > max_hops:
                return VirtualSymlinkCheck(False, False, True, raw_target, None, "loop")
            hop_target = symlinks[candidate_rel]
            if "\x00" in hop_target or is_absolute_link_target(hop_target):
                return VirtualSymlinkCheck(False, True, False, raw_target, None, "chained_escape")
            queue.extendleft(reversed(hop_target.replace("\\", "/").split("/")))
            continue

        cur_parts.append(seg)

    resolved = "/".join(cur_parts)
    return VirtualSymlinkCheck(True, False, False, raw_target, resolved, "ok")


def discover_virtual_skill_roots(
    files: dict[str, bytes],
    symlinks: dict[str, str],
    *,
    extra_file_paths: Sequence[str] = (),
) -> list[str]:
    """Discover skill root prefixes (`""` for repo root or `"skills/demo"`) mirroring `scanner.discover_skill_roots`."""
    all_regular = set(files.keys()) | set(extra_file_paths)
    # Build directory -> child files / child subdirs index
    dir_files: dict[str, set[str]] = {}
    dir_symlinks: dict[str, set[str]] = {}
    dir_subdirs: dict[str, set[str]] = {}

    def _register_parents(rel_path: str) -> str:
        parts = rel_path.split("/")
        for i in range(len(parts) - 1):
            parent = "/".join(parts[:i])
            child = parts[i]
            dir_subdirs.setdefault(parent, set()).add(child)
        return "/".join(parts[:-1])

    for fp in all_regular:
        parent = _register_parents(fp)
        dir_files.setdefault(parent, set()).add(fp.rsplit("/", 1)[-1])

    for sp in symlinks:
        parent = _register_parents(sp)
        dir_symlinks.setdefault(parent, set()).add(sp.rsplit("/", 1)[-1])

    def _has_safe_skill_md(prefix: str) -> bool:
        for fname in sorted(dir_files.get(prefix, ())):
            if fname in ("SKILL.md", "skill.md"):
                return True
        for sname in sorted(dir_symlinks.get(prefix, ())):
            if sname in ("SKILL.md", "skill.md"):
                rel_sym = f"{prefix}/{sname}" if prefix else sname
                chk = validate_virtual_symlink(rel_sym, symlinks)
                if chk.contained and chk.resolved_rel_path in all_regular:
                    return True
        return False

    skill_roots: list[str] = []
    visited: set[str] = set()

    def _visit(prefix: str, depth: int) -> None:
        if depth > 6 or prefix in visited:
            return
        visited.add(prefix)
        if _has_safe_skill_md(prefix):
            skill_roots.append(prefix)
            return
        for sub in sorted(dir_subdirs.get(prefix, ())):
            if sub in _VIRTUAL_SKIP_DIRS:
                continue
            child_prefix = f"{prefix}/{sub}" if prefix else sub
            if sub.startswith("."):
                if sub == ".github":
                    for gh_sub in ("plugins", "skills"):
                        if gh_sub in dir_subdirs.get(child_prefix, ()):
                            _visit(f"{child_prefix}/{gh_sub}", depth + 2)
                    continue
                if sub not in _VIRTUAL_ALLOWED_DOT_DIRS:
                    continue
            _visit(child_prefix, depth + 1)

    _visit("", 0)
    return skill_roots


def extract_frontmatter_name_from_bytes(raw: bytes) -> Optional[str]:
    """Extract top-level YAML frontmatter `name:` from raw `SKILL.md` bytes."""
    text = raw[:8192].decode("utf-8", errors="replace").lstrip("\ufeff")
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
            val = re.sub(r"\s+#.*$", "", val).strip()
        return val or None
    return None


def extract_virtual_skill_frontmatter_name(tree: BareGitTree, prefix: str) -> Optional[str]:
    """Extract YAML frontmatter `name:` from `SKILL.md` / `skill.md` at `prefix` inside `tree`."""
    candidates = ("SKILL.md", "skill.md")
    for cand in candidates:
        rel = f"{prefix}/{cand}" if prefix else cand
        if rel in tree.files:
            return extract_frontmatter_name_from_bytes(tree.files[rel])
        if rel in tree.symlinks:
            chk = validate_virtual_symlink(rel, tree.symlinks)
            if chk.contained and chk.resolved_rel_path and chk.resolved_rel_path in tree.files:
                return extract_frontmatter_name_from_bytes(tree.files[chk.resolved_rel_path])
    return None


def slice_bare_subtree(
    tree: BareGitTree,
    prefix: str,
) -> tuple[dict[str, bytes], dict[str, str], dict[str, str], dict[str, tuple[str, int, bytes]]]:
    """Return `(sub_files, sub_symlinks, sub_modes, sub_oversized)` relative to `prefix`."""
    pfx = prefix.strip("/")
    lead = f"{pfx}/" if pfx else ""

    sub_files: dict[str, bytes] = {}
    sub_modes: dict[str, str] = {}
    sub_symlinks: dict[str, str] = {}
    sub_oversized: dict[str, tuple[str, int, bytes]] = {}

    for rel, data in tree.files.items():
        if not lead:
            sub_files[rel] = data
            sub_modes[rel] = tree.file_modes.get(rel, "100644")
        elif rel.startswith(lead):
            sub_rel = rel[len(lead):]
            sub_files[sub_rel] = data
            sub_modes[sub_rel] = tree.file_modes.get(rel, "100644")

    for rel, target in tree.symlinks.items():
        if not lead:
            sub_symlinks[rel] = target
        elif rel.startswith(lead):
            sub_symlinks[rel[len(lead):]] = target

    for rel, spec in tree.oversized_files.items():
        if not lead:
            sub_oversized[rel] = spec
            sub_modes[rel] = tree.file_modes.get(rel, "100644")
        elif rel.startswith(lead):
            sub_rel = rel[len(lead):]
            sub_oversized[sub_rel] = spec
            sub_modes[sub_rel] = tree.file_modes.get(rel, "100644")

    return sub_files, sub_symlinks, sub_modes, sub_oversized


def materialize_bare_subtree(
    tree: BareGitTree,
    prefix: str,
    dst_root: Path,
    *,
    timeout: float = DEFAULT_STREAM_TIMEOUT,
    env: Optional[dict[str, str]] = None,
) -> None:
    """Materialize an ALREADY-APPROVED skill subtree directly from verified blobs into `dst_root`.

    Validates all virtual symlinks and case-insensitive path collisions BEFORE writing any bytes,
    never invokes `git checkout` or smudge filters, never creates `.git/`, preserves executable bits,
    and verifies every created symlink with `_fs_boundary.check_contained_symlink`.
    """
    sub_files, sub_symlinks, sub_modes, sub_oversized = slice_bare_subtree(tree, prefix)

    # 1. Fail-closed virtual symlink containment check before touching disk
    for rel_link in sorted(sub_symlinks):
        chk = validate_virtual_symlink(rel_link, sub_symlinks)
        if not chk.contained:
            raise BareGitError(
                f"Refusing symlink escaping skill root ({chk.reason}): {rel_link} -> {chk.raw_target}"
            )

    # 2. Detect case-insensitive path collisions & file-vs-directory conflicts upfront
    all_paths = sorted(set(sub_files) | set(sub_symlinks) | set(sub_oversized))
    seen_lower: dict[str, str] = {}
    dir_prefixes_lower: set[str] = set()
    for rel in all_paths:
        _validate_git_tree_path(rel)
        low = rel.lower()
        if low in seen_lower:
            raise BareGitError(
                f"Case-insensitive path collision inside skill tree: `{seen_lower[low]}` vs `{rel}`."
            )
        seen_lower[low] = rel
        parts = rel.split("/")
        for i in range(1, len(parts)):
            dir_prefixes_lower.add("/".join(parts[:i]).lower())

    for low, orig in seen_lower.items():
        if low in dir_prefixes_lower:
            raise BareGitError(f"Path conflicts with directory prefix inside skill tree: `{orig}`.")

    # 3. Create destination root and write verified regular files
    try:
        dst_root.mkdir(parents=True, exist_ok=True)
        dst_real = dst_root.resolve()
    except OSError as exc:
        raise BareGitError(f"Failed to prepare destination directory `{dst_root}`: {exc}") from exc

    iso_env = build_isolated_git_env() if env is None else env

    for rel in sorted(sub_files):
        out_path = dst_real.joinpath(*rel.split("/"))
        try:
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_bytes(sub_files[rel])
            if os.name == "posix":
                os.chmod(out_path, 0o755 if sub_modes.get(rel) == "100755" else 0o644)
        except OSError as exc:
            raise BareGitError(f"Failed to write verified file `{rel}`: {exc}") from exc

    for rel in sorted(sub_oversized):
        sha, expected_size, _head = sub_oversized[rel]
        out_path = dst_real.joinpath(*rel.split("/"))
        try:
            out_path.parent.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise BareGitError(f"Failed to prepare directory for `{rel}`: {exc}") from exc
        _stream_blob_to_file(
            tree.bare_dir,
            sha,
            out_path,
            expected_size=expected_size,
            env=iso_env,
            timeout=timeout,
        )
        if os.name == "posix":
            try:
                os.chmod(out_path, 0o755 if sub_modes.get(rel) == "100755" else 0o644)
            except OSError as exc:
                raise BareGitError(f"Failed to set permissions on `{rel}`: {exc}") from exc

    # 4. Create validated relative symlinks and verify each with `_fs_boundary`
    created_links: list[tuple[Path, Path]] = []
    for rel_link in sorted(sub_symlinks):
        raw_target = sub_symlinks[rel_link]
        parts = rel_link.split("/")
        out_link = dst_real.joinpath(*parts)
        rel_dir = Path(*parts[:-1]) if len(parts) > 1 else Path(".")
        try:
            out_link.parent.mkdir(parents=True, exist_ok=True)
            # Determine if target resolves to a directory inside dst_real (helpful on Windows)
            chk = validate_virtual_symlink(rel_link, sub_symlinks)
            is_dir_target = bool(
                chk.resolved_rel_path is not None
                and chk.resolved_rel_path.lower() in dir_prefixes_lower
            )
            if is_dir_target:
                os.symlink(raw_target, out_link, target_is_directory=True)
            else:
                os.symlink(raw_target, out_link)
        except OSError as exc:
            raise BareGitError(f"Failed to create symlink `{rel_link}`: {exc}") from exc
        created_links.append((out_link, rel_dir))

    for out_link, rel_dir in created_links:
        res = check_contained_symlink(out_link, dst_real, parent_rel=rel_dir)
        if not res.contained:
            try:
                out_link.unlink()
            except OSError:
                pass
            raise BareGitError(
                f"Refusing symlink escaping destination root after materialization ({res.reason}): {out_link}"
            )
