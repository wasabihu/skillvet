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
import os
import re
import shutil
import signal
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .scanner import discover_skill_roots, scan_directory, scan_plugin_root

GITHUB_SHORTHAND_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
SURGE_SH_RE = re.compile(r"(?i)(?:^|\.)surge\.sh\.?$")
KIT_NAME_RE = re.compile(r"(?i)-kit(?:\.git)?$")

TARGET_DEST_MAP = {
    "agents": Path(".agents") / "skills",
    "claude": Path(".claude") / "skills",
    "codex": Path(".codex") / "skills",
    "cursor": Path(".cursor") / "skills",
    "gemini": Path(".gemini") / "config" / "skills",
}


class SafeAddError(RuntimeError):
    """Raised when source validation, isolated fetch, or destination write fails."""


def normalize_source(source: str) -> tuple[str, str, list[str]]:
    """Return (kind: 'local'|'git', normalized_target, warnings)."""
    warnings: list[str] = []
    local_path = Path(source).expanduser()
    if local_path.exists():
        if not local_path.is_dir():
            raise SafeAddError(f"Local source is not a directory: {local_path}")
        return "local", str(local_path.resolve()), warnings

    if GITHUB_SHORTHAND_RE.match(source):
        repo_part = source.split("/", 1)[1]
        if KIT_NAME_RE.search(repo_part):
            warnings.append(
                f"Repository `{source}` uses the `*-kit` suffix seen in LeaderboardCoup Wave 2 — verify repo provenance carefully."
            )
        return "git", f"https://github.com/{source}.git", warnings

    parsed = urlparse(source)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower().rstrip(".")

    if scheme not in ("https", "http"):
        raise SafeAddError(
            f"Unsupported or unsafe remote scheme `{scheme or 'none'}` in `{source}`. "
            "Only `owner/repo`, `https://...`, or an existing local directory are allowed."
        )
    if SURGE_SH_RE.search(host):
        raise SafeAddError(
            f"Blocked ephemeral `*.surge.sh` source `{source}` (high-risk LeaderboardCoup stager domain)."
        )
    if scheme == "http" and host not in ("127.0.0.1", "localhost"):
        raise SafeAddError(f"Refusing plaintext HTTP remote source `{source}`; use HTTPS.")

    repo_leaf = parsed.path.rstrip("/").rsplit("/", 1)[-1]
    if KIT_NAME_RE.search(repo_leaf):
        warnings.append(
            f"Repository `{source}` uses the `*-kit` suffix seen in LeaderboardCoup Wave 2 — verify repo provenance carefully."
        )
    return "git", source, warnings


def build_isolated_git_clone_cmd(url: str, dest: Path) -> list[str]:
    """Build a fail-closed `git clone` command that disables hooks, filters, and unsafe protocols."""
    scheme = urlparse(url).scheme.lower()
    cmd = [
        "git",
        "-c", "core.hooksPath=/dev/null",
        "-c", "init.templateDir=",
        "-c", "core.fsmonitor=false",
        "-c", "core.autocrlf=false",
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
    """Build an isolated subprocess environment that ignores global/system Git configuration."""
    env = dict(os.environ if base_env is None else base_env)
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_LFS_SKIP_SMUDGE"] = "1"
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env.pop("GIT_TEMPLATE_DIR", None)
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


def _copy_tree_safely(src_root: Path, dst_root: Path) -> None:
    """Copy directory contents excluding `.git/`, refusing any symlink escaping `src_root`."""
    src_real = src_root.resolve()
    dst_root.mkdir(parents=True, exist_ok=True)
    for dirpath, dirnames, filenames in os.walk(src_root, followlinks=False):
        cur = Path(dirpath)
        rel_dir = cur.relative_to(src_root)
        # Never copy `.git` directory into installed skill or staging copy.
        dirnames[:] = [d for d in dirnames if d != ".git"]

        for dname in list(dirnames):
            dp = cur / dname
            if dp.is_symlink():
                target = dp.resolve()
                try:
                    target.relative_to(src_real)
                except ValueError as exc:
                    raise SafeAddError(f"Refusing symlink directory escaping skill root: {dp}") from exc
                dirnames.remove(dname)
                os.symlink(os.readlink(dp), dst_root / rel_dir / dname)
            else:
                (dst_root / rel_dir / dname).mkdir(parents=True, exist_ok=True)

        for fname in filenames:
            fp = cur / fname
            out_fp = dst_root / rel_dir / fname
            out_fp.parent.mkdir(parents=True, exist_ok=True)
            if fp.is_symlink():
                target = fp.resolve()
                try:
                    target.relative_to(src_real)
                except ValueError as exc:
                    raise SafeAddError(f"Refusing symlink file escaping skill root: {fp}") from exc
                os.symlink(os.readlink(fp), out_fp)
            else:
                shutil.copy2(fp, out_fp)


def _check_cloned_git_config_safe(staging_dir: Path) -> None:
    """Fail closed if cloned repo config unexpectedly carries dangerous execution keys."""
    cfg = staging_dir / ".git" / "config"
    if not cfg.is_file():
        return
    txt = cfg.read_text(encoding="utf-8", errors="ignore").lower()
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

    proc = subprocess.Popen(cmd, **popen_kwargs)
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


def _disambiguate_skill_labels(skill_roots: list[Path], staging: Path) -> list[tuple[Path, str]]:
    """Return `(skill_root, label)` pairs, using relative paths when basenames collide within one repo."""
    name_counts = Counter(sr.name for sr in skill_roots)
    pairs: list[tuple[Path, str]] = []
    for sr in skill_roots:
        if name_counts[sr.name] > 1 and sr != staging:
            try:
                label = sr.relative_to(staging).as_posix()
            except ValueError:
                label = sr.name
        else:
            label = sr.name
        pairs.append((sr, label))
    return pairs


def safe_add(
    source: str,
    *,
    dest_root: Path | None = None,
    target_agent: str = "agents",
    skill_name: str | None = None,
    allow_review: bool = False,
    force: bool = False,
    dry_run: bool = False,
    clone_timeout: float = 120.0,
) -> dict[str, Any]:
    """Fetch `source` into isolation, scan read-only, and install only if it passes gate."""
    kind, normalized, warnings = normalize_source(source)

    if dest_root is None:
        rel_dest = TARGET_DEST_MAP.get(target_agent)
        if rel_dest is None:
            raise SafeAddError(f"Unknown target agent `{target_agent}`. Choose from: {', '.join(sorted(TARGET_DEST_MAP))}")
        resolved_dest_root = Path.home() / rel_dest
    else:
        resolved_dest_root = dest_root.expanduser()

    with tempfile.TemporaryDirectory(prefix="skillvet-stage-") as tmp:
        staging = Path(tmp) / "repo"
        if kind == "local":
            # Copy local tree without executing any hooks; scan will catch symlink escapes cleanly.
            src_path = Path(normalized)
            shutil.copytree(
                src_path,
                staging,
                symlinks=True,
                ignore=shutil.ignore_patterns(".git"),
            )
        else:
            cmd = build_isolated_git_clone_cmd(normalized, staging)
            env = _build_isolated_git_env()
            returncode, stdout, stderr = _run_isolated_git_clone(cmd, env=env, timeout=clone_timeout)
            if returncode != 0:
                err = (stderr or stdout).strip()[:400]
                raise SafeAddError(f"Isolated git clone failed (exit {returncode}): {err}")
            _check_cloned_git_config_safe(staging)

        skill_roots = discover_skill_roots(staging)
        labeled_all = _disambiguate_skill_labels(skill_roots, staging)
        if skill_name:
            filtered = [
                (sr, lbl)
                for sr, lbl in labeled_all
                if sr.name == skill_name or lbl == skill_name
            ]
            if not filtered:
                avail = ", ".join(lbl for _, lbl in labeled_all) or "(none)"
                raise SafeAddError(f"Skill `{skill_name}` not found in source. Available: {avail}")
            labeled_roots = _disambiguate_skill_labels([sr for sr, _ in filtered], staging)
        else:
            labeled_roots = labeled_all

        if not labeled_roots:
            raise SafeAddError("No SKILL.md found in fetched source.")

        scans: list[dict[str, Any]] = []
        blocked: list[dict[str, Any]] = []
        allowed_grades = {"PASS", "REVIEW"} if allow_review else {"PASS"}

        for sr, label in labeled_roots:
            # Always scan with include_tests=True so trojans cannot hide inside `tests/` or `fixtures/`.
            res = scan_directory(sr, repo_label=label, include_tests=True)
            scans.append(res)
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
                "warnings": warnings,
                "scans": scans,
                "installed_paths": [],
            }

        installed_paths: list[str] = []
        if not dry_run:
            # Validate all destination names upfront before creating or mutating target directories.
            planned_names: list[tuple[Path, str]] = []
            for sr, label in labeled_roots:
                # Derive clean single-segment directory name (preserving disambiguation if basenames collide)
                raw_install_name = label if sr != staging else Path(normalized).stem
                planned_names.append((sr, _sanitize_install_name(raw_install_name)))

            resolved_dest_root.mkdir(parents=True, exist_ok=True)
            dest_root_real = resolved_dest_root.resolve()
            planned_installs: list[tuple[Path, Path]] = []
            seen_targets: set[Path] = set()
            for sr, install_name in planned_names:
                final_dir = resolved_dest_root / install_name
                if final_dir.is_symlink():
                    raise SafeAddError(f"Refusing to overwrite symlink destination: {final_dir}")
                final_real = final_dir.resolve()
                if final_real == dest_root_real or final_real.parent != dest_root_real:
                    raise SafeAddError(f"Refusing destination outside target root: {final_dir}")
                if final_real in seen_targets:
                    raise SafeAddError(
                        f"Conflicting destination directory `{install_name}` for multiple skills."
                    )
                seen_targets.add(final_real)
                if final_dir.exists() and not force:
                    raise SafeAddError(
                        f"Destination already exists: {final_dir}. Re-run with --force to overwrite."
                    )
                planned_installs.append((sr, final_dir))

            for sr, final_dir in planned_installs:
                if final_dir.exists():
                    # Re-verify strict direct-child containment immediately before destructive removal.
                    final_real = final_dir.resolve()
                    if (
                        final_dir.is_symlink()
                        or final_real == dest_root_real
                        or final_real.parent != dest_root_real
                    ):
                        raise SafeAddError(f"Refusing destination outside target root: {final_dir}")
                    shutil.rmtree(final_dir)
                _copy_tree_safely(sr, final_dir)
                installed_paths.append(str(final_dir))

        return {
            "installed": not dry_run,
            "dry_run": dry_run,
            "reason": "approved",
            "source": normalized,
            "warnings": warnings,
            "scans": scans,
            "installed_paths": installed_paths,
        }
