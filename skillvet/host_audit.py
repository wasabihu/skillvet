"""Anti-self-delete host forensic auditor for AI Agent Skill supply-chain attacks.

Why directory-only scanners miss campaigns like LeaderboardCoup:
Malicious post-install scripts overwrite/delete themselves immediately after
running. A skill folder can look completely clean on disk while the host was
already exposed.

`audit_host` combines four read-only, zero-network forensic layers:
  1. Global & project lockfiles (`~/.agents/.skill-lock.json`, `skills-lock.json`)
  2. Shell command histories (zsh, bash, fish, PowerShell) with secret redaction
  3. Known Windows / WSL dropped payload artifacts (`dxgibudget.exe`, `icmhost.exe`)
  4. Multi-agent skill directory auto-discovery + deterministic static scanning
"""

from __future__ import annotations

import glob
import inspect
import json
import os
import re
import stat
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from . import scanner as _scanner_mod
from .core.net_policy import (
    SURGE_SH_RE,
    URL_RE,
    contains_surge_sh as _has_surge_sh,
    is_loopback_host as _core_is_loopback_host,
    is_loopback_url as _core_is_loopback_url,
    is_strict_loopback_target as _core_is_strict_loopback_target,
)
from .core.shell_parser import (
    FETCH_BINS as _FETCH_BINS,
    SHELL_PIPE_SINKS as _SHELL_PIPE_SINKS,
    exe_name as _exe_name,
    extract_command_fetch_targets as _extract_fetch_destination_targets,
    has_non_loopback_fetch_target as _has_non_loopback_fetch_target,
    parse_command_ops as _parse_command_ops,
    parse_interpreter_invocation as _parse_interpreter_invocation,
    split_pipe_stages as _core_split_pipe_stages,
    split_shell_chain_segments as _core_split_shell_chain_segments,
    strip_leading_wrappers as _strip_leading_wrappers,
)
from .guard import inspect_command_string
from .scanner import SEV_ORDER, all_urls_official_installer, scan_directory

KNOWN_WINDOWS_PAYLOADS = ("dxgibudget.exe", "icmhost.exe")

KIT_REPO_RE = re.compile(r"(?i)(?:github\.com[:/]|^|\s|[\"'])[a-z0-9_.-]+/[a-z0-9_.-]*-kit(?:\.git)?(?:/|$|\s|[\"'])")
ISO_DATE_PREFIX_RE = re.compile(r"^\d{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])")
ZSH_EXTENDED_PREFIX_RE = re.compile(r"^:\s*\d+:\d+;")
HISTORY_SHELL_META_RE = re.compile(
    r"(?:;|&&|\|\||\||\$\(|`|<\(|\n|(?<!\\)(?:\s&(?!>)|(?<![<>])&\s|(?<![<>])&$))"
)

HISTORY_SKILLS_ADD_RE = re.compile(
    r"(?i)\b(?:npx|bunx|pnpx|pnpm\s+dlx|yarn\s+dlx|npm\s+exec|bun\s+x)?\s*"
    r"(?:-[a-zA-Z0-9-]+\s+){0,4}(?:vercel-labs/)?skills(?:@[^\s]+)?\s+(?:add|i|install)\b"
)
HISTORY_SKILLS_SH_RE = re.compile(r"(?i)\bskills\.sh\b")
HISTORY_PAYLOAD_RE = re.compile(r"(?i)\b(?:dxgibudget\.exe|icmhost\.exe)\b")
HISTORY_FETCH_HINT_RE = re.compile(r"(?i)\b(?:curl|wget|fetch|iwr|irm|invoke-webrequest|invoke-restmethod)\b")
_HISTORY_INLINE_INTERP_RE = re.compile(
    r"(?i)\b(?:python(?:\d+(?:\.\d+)*)?|node(?:js)?|bun|deno|ruby(?:\d+(?:\.\d+)*)?|"
    r"perl(?:\d+(?:\.\d+)*)?|php(?:\d+(?:\.\d+)*)?|pwsh(?:\.exe)?|powershell(?:\.exe)?|"
    r"(?:ba|z|da|k|a)?sh(?:\d+(?:\.\d+)*)?|fish)\b"
)
_HISTORY_INLINE_FLAG_RE = re.compile(
    r"(?i)(?:\s-[A-Za-z0-9]{0,6}[cerp](?:[\s\"'=]|$)|"
    r"\s--?(?:eval|print|command|encodedcommand|enc)(?:[\s\"'=]|$)|\beval\s)"
)
HISTORY_INLINE_EXEC_HINT_RE = re.compile(
    r"(?i)\b(?:python(?:\d+(?:\.\d+)*)?|node(?:js)?|bun|deno|ruby(?:\d+(?:\.\d+)*)?|"
    r"perl(?:\d+(?:\.\d+)*)?|php(?:\d+(?:\.\d+)*)?|pwsh(?:\.exe)?|powershell(?:\.exe)?|"
    r"(?:ba|z|da|k|a)?sh(?:\d+(?:\.\d+)*)?|fish)\b[^\n]*"
    r"(?:\s-[A-Za-z0-9]{0,6}[cerp](?:[\s\"'=]|$)|"
    r"\s--?(?:eval|print|command|encodedcommand|enc)(?:[\s\"'=]|$)|\beval\s)"
)
HISTORY_TEMP_SCRIPT_DL_RE = re.compile(
    r"(?i)(?:-o|--output(?:-document)?|-O|-P|--directory-prefix|-OutFile|>>?)\s*=?\s*"
    r"[\"']?(?:/tmp/|/var/tmp/|/private/tmp/|/dev/shm/|/(?:private/)?var/folders/|"
    r"\$TMPDIR/|\$TMP/|\$\{(?:TMPDIR|TMP)(?:%%?/|(?::?[-=][^}]*))?\}(?:/|(?=[A-Za-z0-9_.-]))|"
    r"%TEMP%[\\/]|%TMP%[\\/]|\$\{?env:(?:TEMP|TMP)\}?[\\/]|[A-Za-z]:[\\/]Windows[\\/]Temp[\\/])"
    r"[^\s\"']*\.(?:sh|bash|zsh|mjs|cjs|js|py|ps1|exe|bin|dmg|pkg)\b"
)

# Scrub secrets before ever echoing a shell history line or lockfile field.
SECRET_SCRUB_PATTERNS = (
    (re.compile(r'([A-Za-z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|AUTH|CRED)[A-Za-z0-9_]*=)"(?:\\.|[^"\\\n])*"', re.I), r'\1"<REDACTED>"'),
    (re.compile(r"([A-Za-z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|AUTH|CRED)[A-Za-z0-9_]*=)'[^'\n]*'", re.I), r"\1'<REDACTED>'"),
    (re.compile(r"([A-Za-z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|AUTH|CRED)[A-Za-z0-9_]*=)(?!\"<REDACTED>\"|'<REDACTED>')(\S+)", re.I), r"\1<REDACTED>"),
    (re.compile(r'((?:^|[\s;|&(])--(?:http-|ftp-|proxy-)?password(?:\s+|=))"(?:\\.|[^"\\\n])*"', re.I), r'\1"<REDACTED>"'),
    (re.compile(r"((?:^|[\s;|&(])--(?:http-|ftp-|proxy-)?password(?:\s+|=))'[^'\n]*'", re.I), r"\1'<REDACTED>'"),
    (re.compile(r"((?:^|[\s;|&(])--(?:http-|ftp-|proxy-)?password(?:\s+|=))(?!\"<REDACTED>\"|'<REDACTED>'|<REDACTED>)(\S+)", re.I), r"\1<REDACTED>"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "<REDACTED_GH_TOKEN>"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}\b"), "<REDACTED_GH_TOKEN>"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"), "<REDACTED_API_KEY>"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "<REDACTED_AWS_KEY>"),
    (re.compile(r"(https?://)[^/\s@?#'\"]+@", re.I), r"\1<REDACTED>@"),
    (re.compile(r'("\s*Authorization\s*:\s*(?:Bearer|Basic|Token|ApiKey|Api-Key)\s+)(?!<REDACTED)(?:\\.|[^"\\\n])*"', re.I), r'\1<REDACTED>"'),
    (re.compile(r"('\s*Authorization\s*:\s*(?:Bearer|Basic|Token|ApiKey|Api-Key)\s+)(?!<REDACTED)[^'\n]*'", re.I), r"\1<REDACTED>'"),
    (re.compile(r"(\bAuthorization\s*:\s*(?:Bearer|Basic|Token|ApiKey|Api-Key)\s+)(?!<REDACTED)([^\s'\"`]+)", re.I), r"\1<REDACTED>"),
    (re.compile(r'("\s*(?:X-API-Key|X-Auth-Token|X-Access-Token)\s*:\s*)(?!<REDACTED)(?:\\.|[^"\\\n])*"', re.I), r'\1<REDACTED>"'),
    (re.compile(r"('\s*(?:X-API-Key|X-Auth-Token|X-Access-Token)\s*:\s*)(?!<REDACTED)[^'\n]*'", re.I), r"\1<REDACTED>'"),
    (re.compile(r"(\b(?:X-API-Key|X-Auth-Token|X-Access-Token)\s*:\s*)(?!<REDACTED)([^\s'\"`]+)", re.I), r"\1<REDACTED>"),
    (re.compile(r"(Bearer\s+)(?!<REDACTED)[A-Za-z0-9._~+/=-]{8,}", re.I), r"\1<REDACTED>"),
)
_CURL_CMD_WORD_RE = re.compile(r"(?i)\bcurl(?:\.exe)?\b")
_CURL_USER_FLAG_PATTERNS = (
    (re.compile(r'((?:^|[\s;|&(])(?:-u\s*|-u=|--(?:proxy-)?user(?:\s+|=)))"(?:\\.|[^"\\\n])*"', re.I), r'\1"<REDACTED>"'),
    (re.compile(r"((?:^|[\s;|&(])(?:-u\s*|-u=|--(?:proxy-)?user(?:\s+|=)))'[^'\n]*'", re.I), r"\1'<REDACTED>'"),
    (re.compile(r"((?:^|[\s;|&(])(?:-u(?:\s+|=)|--(?:proxy-)?user(?:\s+|=)))(?!\"<REDACTED>\"|'<REDACTED>'|<REDACTED>)(\S+)", re.I), r"\1<REDACTED>"),
    (re.compile(r'((?:^|[\s;|&(])-[fsSLkiIvOgGN46Rz]+u\s+)"(?:\\.|[^"\\\n])*"'), r'\1"<REDACTED>"'),
    (re.compile(r"((?:^|[\s;|&(])-[fsSLkiIvOgGN46Rz]+u\s+)'[^'\n]*'"), r"\1'<REDACTED>'"),
    (re.compile(r"((?:^|[\s;|&(])-[fsSLkiIvOgGN46Rz]+u\s+)(?!\"<REDACTED>\"|'<REDACTED>'|<REDACTED>)(\S+)"), r"\1<REDACTED>"),
    (re.compile(r"((?:^|[\s;|&(])-u)(?!=)(?!\"<REDACTED>\"|'<REDACTED>'|<REDACTED>)(?=\S)(\S+)"), r"\1<REDACTED>"),
)

_HISTORY_HIGH_GUARD_CODES = frozenset({
    "TEMP_DIR_FETCH_AND_EXEC",
    "REMOTE_FETCH_AND_EXEC",
    "REMOTE_FETCH_PIPE_EXEC",
    "INLINE_REMOTE_FETCH_EXEC",
})

MAX_HISTORY_READ_BYTES = 10 * 1024 * 1024  # 10 MiB tail cap
MAX_LOCKFILE_BYTES = 2 * 1024 * 1024  # 2 MiB lockfile cap
SKIP_WALK_DIRS = frozenset({
    ".git", "node_modules", "target", ".venv", "venv", "dist", "build",
    ".next", "__pycache__", ".cache", "Library",
})
PROJECT_AGENT_HIDDEN_DIRS = frozenset({".agents", ".claude", ".codex"})


def _is_loopback_host(host: str) -> bool:
    return _core_is_loopback_host(host, allow_unspecified=True)


def _is_loopback_url(url: str) -> bool:
    """Return True only for strict loopback HTTP(S) URLs with no userinfo spoofing."""
    return _core_is_loopback_url(url, allow_unspecified=True)


def _is_strict_loopback_target(tok: str) -> bool:
    """Return True only when a fetch destination token is strictly a loopback URL/host."""
    return _core_is_strict_loopback_target(tok, allow_unspecified=True)


def _split_top_level_clauses(cmd: str) -> list[str]:
    """Split a shell command on top-level `;`, `&&`, `||`, `&`, and newlines outside quotes/parens."""
    return _core_split_shell_chain_segments(
        cmd,
        split_newlines=True,
        split_background=True,
        strip_comments=False,
        track_all_parens=True,
    )


def _split_top_level_pipes(clause: str) -> list[str]:
    """Split a single clause on top-level `|` / `|&` outside quotes/parens."""
    return _core_split_pipe_stages(clause, track_all_parens=True)


def _is_shell_stdin_pipe_stage(stage: str) -> bool:
    """Return True if a pipeline stage executes piped stdin via a shell interpreter.

    Uses `skillvet.core.shell_parser` so `env -S`, `builtin`, `command`, `exec`,
    `nohup`, `timeout`, `sudo`, `zsh -1c`, `sh -s -- -c foo`, and `$'...'` match
    `guard.py` with zero drift.
    """
    ops = _parse_command_ops(stage)
    for op in ops:
        core = _strip_leading_wrappers(op.argv)
        if not core:
            continue
        exe = _exe_name(core[0])
        if exe not in _SHELL_PIPE_SINKS:
            continue
        if exe in ("iex", "invoke-expression"):
            return True
        parsed = _parse_interpreter_invocation(exe, core[1:])
        if parsed.mode == "stdin":
            return True
    return False


def _inspect_history_exec_risk(cmd: str) -> str | None:
    """Run guard inspection without letting a lower-severity `skills add` clause or loopback decoy hide a HIGH exec."""
    guard_hit = inspect_command_string(cmd, block_temp_exec=False)
    if guard_hit and guard_hit[0] in _HISTORY_HIGH_GUARD_CODES:
        return guard_hit[0]

    clauses = _split_top_level_clauses(cmd)
    if len(clauses) > 1 and (guard_hit is None or guard_hit[0] not in _HISTORY_HIGH_GUARD_CODES):
        non_skills = [c for c in clauses if not HISTORY_SKILLS_ADD_RE.search(c)]
        if non_skills and len(non_skills) < len(clauses):
            remainder = " && ".join(non_skills)
            sub_hit = inspect_command_string(remainder, block_temp_exec=False)
            if sub_hit and sub_hit[0] in _HISTORY_HIGH_GUARD_CODES:
                return sub_hit[0]

    # Defense-in-depth for G-P0-6: catch schemeless remote fetch piped to shell even when a loopback decoy URL is present
    for clause in clauses:
        stages = _split_top_level_pipes(clause)
        if len(stages) < 2:
            continue
        saw_remote_fetch = False
        for stage in stages:
            if not saw_remote_fetch:
                if HISTORY_FETCH_HINT_RE.search(stage) and _has_non_loopback_fetch_target(stage):
                    saw_remote_fetch = True
            elif _is_shell_stdin_pipe_stage(stage):
                return "REMOTE_FETCH_PIPE_EXEC"
    return None


def _is_on_or_after_dec_2026(ts: str) -> bool:
    s = ts.strip()
    return bool(ISO_DATE_PREFIX_RE.match(s)) and s >= "2026-12-01"


@dataclass
class HostFinding:
    layer: str  # lockfile | history | artifact | directory
    severity: str  # CRITICAL | HIGH | MEDIUM | LOW | INFO
    rule_id: str
    location: str
    reason: str
    evidence: str


def _scrub_curl_user_flags(text: str) -> str:
    """Scrub `curl -u`/`--user` credentials without touching unrelated `-u` flags like `git push -u`."""
    if "curl" not in text.lower():
        return text
    parts: list[str] = []
    buf: list[str] = []
    in_sq = False
    in_dq = False
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "\\" and not in_sq and i + 1 < n:
            buf.append(ch)
            buf.append(text[i + 1])
            i += 2
            continue
        if ch == "'" and not in_dq:
            in_sq = not in_sq
            buf.append(ch)
            i += 1
            continue
        if ch == '"' and not in_sq:
            in_dq = not in_dq
            buf.append(ch)
            i += 1
            continue
        if not in_sq and not in_dq:
            if ch in (";", "\n"):
                parts.append("".join(buf))
                parts.append(ch)
                buf = []
                i += 1
                continue
            if ch in ("&", "|") and i + 1 < n and text[i + 1] == ch:
                parts.append("".join(buf))
                parts.append(ch + ch)
                buf = []
                i += 2
                continue
            if ch == "|":
                parts.append("".join(buf))
                if i + 1 < n and text[i + 1] == "&":
                    parts.append("|&")
                    i += 2
                else:
                    parts.append("|")
                    i += 1
                buf = []
                continue
            if ch == "&":
                prev_ch = text[i - 1] if i > 0 else ""
                next_ch = text[i + 1] if i + 1 < n else ""
                if prev_ch not in (">", "<", "|") and next_ch != ">" and (
                    prev_ch.isspace() or next_ch.isspace() or next_ch == ""
                ):
                    parts.append("".join(buf))
                    parts.append("&")
                    buf = []
                    i += 1
                    continue
        buf.append(ch)
        i += 1
    parts.append("".join(buf))

    out_parts: list[str] = []
    for seg in parts:
        m = _CURL_CMD_WORD_RE.search(seg)
        if not m:
            out_parts.append(seg)
            continue
        prefix = seg[: m.start()]
        tail = seg[m.start() :]
        for pat, repl in _CURL_USER_FLAG_PATTERNS:
            tail = pat.sub(repl, tail)
        out_parts.append(prefix + tail)
    return "".join(out_parts)


def scrub_secrets(text: str) -> str:
    out = _scrub_curl_user_flags(text)
    for pat, repl in SECRET_SCRUB_PATTERNS:
        out = pat.sub(repl, out)
    return out


def _has_inline_exec_hint(cmd: str) -> bool:
    """Linear-time check that a supported runtime interpreter appears before an inline exec flag."""
    m_interp = _HISTORY_INLINE_INTERP_RE.search(cmd)
    if not m_interp:
        return False
    return bool(_HISTORY_INLINE_FLAG_RE.search(cmd, m_interp.end()))


def _truncate(text: str, limit: int = 160) -> str:
    clean = " ".join(text.strip().split())
    return clean if len(clean) <= limit else clean[: limit - 3] + "..."


def _is_regular_lockfile(path: Path) -> bool:
    """Return True only if `path` (following symlinks safely via lstat+stat) is a regular file."""
    try:
        lst = os.lstat(path)
        if stat.S_ISLNK(lst.st_mode):
            st = os.stat(path)
            return stat.S_ISREG(st.st_mode)
        return stat.S_ISREG(lst.st_mode)
    except OSError:
        return False


def _read_regular_lockfile(path: Path) -> str | None:
    """Read a regular lockfile up to `MAX_LOCKFILE_BYTES` without blocking on FIFOs or device nodes."""
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(str(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        if st.st_size > MAX_LOCKFILE_BYTES:
            raise ValueError(f"Lockfile exceeds {MAX_LOCKFILE_BYTES} bytes ({st.st_size} bytes)")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, MAX_LOCKFILE_BYTES + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > MAX_LOCKFILE_BYTES:
                raise ValueError(f"Lockfile exceeds {MAX_LOCKFILE_BYTES} bytes")
        return b"".join(chunks).decode("utf-8", errors="ignore")
    finally:
        os.close(fd)


def _discover_lockfiles(home: Path, projects_dir: Path | None = None, max_depth: int = 4) -> list[Path]:
    candidates: list[Path] = []
    for rel in (
        Path(".agents") / ".skill-lock.json",
        Path(".agents") / "skills-lock.json",
        Path(".claude") / ".skill-lock.json",
        Path(".codex") / ".skill-lock.json",
    ):
        p = home / rel
        if _is_regular_lockfile(p):
            candidates.append(p)

    if projects_dir and projects_dir.is_dir():
        root_depth = len(projects_dir.resolve().parts)
        for dirpath, dirnames, filenames in os.walk(projects_dir, followlinks=False):
            cur = Path(dirpath)
            depth = len(cur.resolve().parts) - root_depth
            dirnames[:] = [
                d for d in dirnames
                if d not in SKIP_WALK_DIRS and (not d.startswith(".") or d in PROJECT_AGENT_HIDDEN_DIRS)
            ]
            if depth >= max_depth:
                dirnames[:] = []
            for fname in filenames:
                if fname in (".skill-lock.json", "skills-lock.json"):
                    cand = cur / fname
                    if _is_regular_lockfile(cand):
                        candidates.append(cand)

    dedup: list[Path] = []
    seen: set[Path] = set()
    for p in candidates:
        try:
            real = p.resolve()
        except (OSError, RuntimeError):
            continue
        if real not in seen:
            seen.add(real)
            dedup.append(p)
    return dedup


def _extract_lock_entries(data: Any) -> list[tuple[str, dict[str, Any]]]:
    entries: list[tuple[str, dict[str, Any]]] = []
    if isinstance(data, dict):
        skills_obj = data.get("skills")
        if isinstance(skills_obj, dict):
            for name, meta in skills_obj.items():
                if isinstance(meta, dict):
                    entries.append((str(name), meta))
        elif isinstance(skills_obj, list):
            for item in skills_obj:
                if isinstance(item, dict):
                    entries.append((str(item.get("name", "unknown")), item))
    return entries


def audit_lockfiles(
    home: Path,
    projects_dir: Path | None = None,
) -> tuple[list[dict[str, Any]], list[HostFinding]]:
    lockfiles = _discover_lockfiles(home, projects_dir=projects_dir)
    inventory: list[dict[str, Any]] = []
    findings: list[HostFinding] = []

    for lf in lockfiles:
        if not _is_regular_lockfile(lf):
            continue
        try:
            raw_text = _read_regular_lockfile(lf)
            if raw_text is None:
                continue
            data = json.loads(raw_text)
        except Exception as exc:
            findings.append(HostFinding(
                layer="lockfile",
                severity="LOW",
                rule_id="LOCKFILE_PARSE_ERROR",
                location=str(lf),
                reason=f"Could not parse lockfile JSON: {exc}",
                evidence=lf.name,
            ))
            continue

        for name, meta in _extract_lock_entries(data):
            source = str(meta.get("source") or "")
            source_url = str(meta.get("sourceUrl") or meta.get("url") or "")
            installed_at = str(meta.get("installedAt") or "")
            updated_at = str(meta.get("updatedAt") or "")
            combined_src = f"{source} {source_url}".strip()

            safe_name = scrub_secrets(name)
            safe_source = scrub_secrets(source)
            safe_source_url = scrub_secrets(source_url)
            safe_combined_src = scrub_secrets(combined_src)
            safe_installed_at = scrub_secrets(installed_at)
            safe_updated_at = scrub_secrets(updated_at)

            inventory.append({
                "lockfile": str(lf),
                "name": safe_name,
                "source": safe_source or safe_source_url,
                "installed_at": safe_installed_at,
                "updated_at": safe_updated_at,
            })

            if _has_surge_sh(combined_src):
                findings.append(HostFinding(
                    layer="lockfile",
                    severity="CRITICAL",
                    rule_id="LOCKFILE_SURGE_SH_SOURCE",
                    location=str(lf),
                    reason="Skill installed from ephemeral *.surge.sh host (LeaderboardCoup Wave 1 IOC).",
                    evidence=f"{safe_name} <- {safe_combined_src}",
                ))
            elif KIT_REPO_RE.search(source) or KIT_REPO_RE.search(source_url):
                findings.append(HostFinding(
                    layer="lockfile",
                    severity="HIGH",
                    rule_id="LOCKFILE_SUSPICIOUS_KIT_REPO",
                    location=str(lf),
                    reason="Skill installed from a `*-kit` GitHub repository (LeaderboardCoup Wave 2 naming pattern; verify repo owner and history).",
                    evidence=f"{safe_name} <- {safe_combined_src} (installed={safe_installed_at or 'unknown'})",
                ))

            if name == "find-skills":
                findings.append(HostFinding(
                    layer="lockfile",
                    severity="MEDIUM",
                    rule_id="LOCKFILE_FIND_SKILLS_ENTRY",
                    location=str(lf),
                    reason="`find-skills` recorded in lockfile; it directs agents to search skills.sh leaderboards and run `npx skills add`.",
                    evidence=f"{safe_name} <- {safe_source or safe_source_url}",
                ))

            if _is_on_or_after_dec_2026(installed_at) or _is_on_or_after_dec_2026(updated_at):
                findings.append(HostFinding(
                    layer="lockfile",
                    severity="INFO",
                    rule_id="LOCKFILE_DEC_2026_INSTALL",
                    location=str(lf),
                    reason="Skill installed or updated during the Dec 2026 LeaderboardCoup campaign window — verify provenance.",
                    evidence=f"{safe_name} <- {safe_source or safe_source_url} (installed={safe_installed_at}, updated={safe_updated_at})",
                ))

    return inventory, findings


def _discover_history_files(home: Path) -> list[Path]:
    paths: list[Path] = []
    for candidate in (
        home / ".zsh_history",
        home / ".bash_history",
        home / ".local" / "share" / "fish" / "fish_history",
        home / "AppData" / "Roaming" / "Microsoft" / "Windows" / "PowerShell" / "PSReadLine" / "ConsoleHost_history.txt",
    ):
        if candidate.is_file():
            paths.append(candidate)

    # WSL mounted Windows PowerShell histories (read-only)
    if os.path.isdir("/mnt"):
        for match in glob.glob("/mnt/*/Users/*/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt"):
            p = Path(match)
            if p.is_file():
                paths.append(p)
    return paths


def _read_tail_lines(path: Path) -> list[str]:
    size = path.stat().st_size
    with path.open("rb") as fh:
        if size > MAX_HISTORY_READ_BYTES:
            fh.seek(size - MAX_HISTORY_READ_BYTES)
            raw = fh.read()
            # Drop partial first line after seek
            nl = raw.find(b"\n")
            if nl != -1:
                raw = raw[nl + 1:]
        else:
            raw = fh.read()
    return raw.decode("utf-8", errors="ignore").splitlines()


def _unescape_fish_history_cmd(raw: str) -> str:
    """Unescape fish_history YAML escapes (`\\n` -> newline, `\\\\` -> literal backslash)."""
    return re.sub(r"\\(\\|n)", lambda m: "\\" if m.group(1) == "\\" else "\n", raw)


def _strip_history_prefix(line: str) -> str:
    # zsh extended history format: `: 1735000000:0;actual command`
    m = re.match(r"^:\s*\d+:\d+;(.*)$", line, re.DOTALL)
    if m:
        return m.group(1)
    # fish history format: `- cmd: actual command`
    m2 = re.match(r"^\s*-\s*cmd:\s*(.*)$", line, re.DOTALL)
    if m2:
        return _unescape_fish_history_cmd(m2.group(1))
    return line


def _has_odd_trailing_backslashes(line: str) -> bool:
    count = 0
    idx = len(line) - 1
    while idx >= 0 and line[idx] == "\\":
        count += 1
        idx -= 1
    return (count % 2) == 1


def _iter_history_entries(lines: list[str], history_path: Path) -> list[tuple[int, str]]:
    """Yield `(1-based start line, merged raw entry)` merging backslash continuations in zsh/bash."""
    merge_continuations = history_path.name in (".zsh_history", ".bash_history")
    if not merge_continuations:
        return [(idx, line) for idx, line in enumerate(lines, start=1)]

    entries: list[tuple[int, str]] = []
    i = 0
    total = len(lines)
    while i < total:
        start_line = i + 1
        cur = lines[i]
        while _has_odd_trailing_backslashes(cur) and i + 1 < total:
            nxt = lines[i + 1]
            # Never merge across a brand-new zsh extended history timestamp record.
            if ZSH_EXTENDED_PREFIX_RE.match(nxt):
                break
            i += 1
            head = cur[:-1]
            if (
                head.endswith((" ", "\t"))
                or head.rstrip().endswith(("|", "&&", "||"))
                or nxt.lstrip().startswith(("|", "&&", "||"))
            ):
                cur = f"{head} {nxt.lstrip()}"
            else:
                cur = f"{head}\n{nxt}"
        entries.append((start_line, cur))
        i += 1
    return entries


def _all_urls_official(cmd: str) -> bool:
    """True only if every non-loopback URL starts with an allowlisted `host/path` prefix."""
    return all_urls_official_installer(cmd)


def audit_shell_histories(home: Path) -> tuple[list[str], list[HostFinding]]:
    files = _discover_history_files(home)
    findings: list[HostFinding] = []
    scanned_paths: list[str] = []

    for hf in files:
        scanned_paths.append(str(hf))
        try:
            lines = _read_tail_lines(hf)
        except OSError:
            continue

        for idx, raw_line in _iter_history_entries(lines, hf):
            cmd = _strip_history_prefix(raw_line).strip()
            if not cmd or cmd.startswith("#"):
                continue

            # Ignore harmless standalone self-auditing / grep / git commit mentions only when
            # there is no shell chaining, piping, subshell, or multiline command syntax.
            first_word = cmd.split(None, 1)[0].lower()
            has_shell_meta: bool | None = None
            if (
                first_word in ("rg", "grep", "egrep", "fgrep", "echo", "printf", "skillvet")
                or cmd.lower().startswith("git commit")
            ):
                has_shell_meta = bool(HISTORY_SHELL_META_RE.search(cmd))
                if not has_shell_meta:
                    continue

            # Defer `scrub_secrets(cmd)` until a finding is actually constructed (~98.6% lines are clean).
            safe_snippet_cache: str | None = None

            def _safe_evidence() -> str:
                nonlocal safe_snippet_cache
                if safe_snippet_cache is None:
                    safe_snippet_cache = _truncate(scrub_secrets(cmd))
                return safe_snippet_cache

            # 1. CRITICAL indicators (highest precedence)
            if HISTORY_PAYLOAD_RE.search(cmd):
                findings.append(HostFinding(
                    layer="history",
                    severity="CRITICAL",
                    rule_id="HISTORY_KNOWN_PAYLOAD_NAME",
                    location=f"{hf}:{idx}",
                    reason="Shell history references known LeaderboardCoup Windows payload binary.",
                    evidence=_safe_evidence(),
                ))
                continue

            has_skills_add = bool(HISTORY_SKILLS_ADD_RE.search(cmd))
            has_ansi_c = "$'" in cmd
            has_fetch_hint = bool(HISTORY_FETCH_HINT_RE.search(cmd)) or (
                has_ansi_c and bool(_extract_fetch_destination_targets(cmd))
            )
            has_inline_hint = _has_inline_exec_hint(cmd)

            if _has_surge_sh(cmd) and (has_skills_add or has_fetch_hint):
                findings.append(HostFinding(
                    layer="history",
                    severity="CRITICAL",
                    rule_id="HISTORY_SURGE_SH_SKILL_OR_FETCH",
                    location=f"{hf}:{idx}",
                    reason="Shell history shows skills/fetch command targeting an ephemeral *.surge.sh host.",
                    evidence=_safe_evidence(),
                ))
                continue

            # 2. HIGH remote pipe-to-shell / fetch-and-exec / inline-exec BEFORE MEDIUM skills.sh/skills-add checks
            is_official_installer = _all_urls_official(cmd) if has_fetch_hint else False
            if has_fetch_hint or has_ansi_c:
                low_cmd = cmd.lower()
                if has_shell_meta is None:
                    has_shell_meta = bool(HISTORY_SHELL_META_RE.search(cmd))
                run_fetch_guard = (
                    has_ansi_c
                    or has_shell_meta
                    or "|" in cmd or "<(" in cmd or "$(" in cmd or "`" in cmd
                    or "&&" in cmd or "||" in cmd or ";" in cmd or "\n" in cmd
                    or "iex" in low_cmd or "invoke-expression" in low_cmd
                    or "tmp" in low_cmd or "temp" in low_cmd or "shm" in low_cmd
                    or "var/folders" in low_cmd
                )
            else:
                run_fetch_guard = False
            official_pipe_finding: HostFinding | None = None
            if run_fetch_guard or has_inline_hint:
                guard_code = _inspect_history_exec_risk(cmd)
                if guard_code in ("TEMP_DIR_FETCH_AND_EXEC", "REMOTE_FETCH_AND_EXEC", "REMOTE_FETCH_PIPE_EXEC"):
                    if is_official_installer:
                        official_pipe_finding = HostFinding(
                            layer="history",
                            severity="INFO",
                            rule_id="HISTORY_KNOWN_INSTALLER_PIPE",
                            location=f"{hf}:{idx}",
                            reason="Shell history shows an official upstream installer invocation (downgraded to INFO).",
                            evidence=_safe_evidence(),
                        )
                    elif guard_code == "TEMP_DIR_FETCH_AND_EXEC":
                        findings.append(HostFinding(
                            layer="history",
                            severity="HIGH",
                            rule_id="HISTORY_TEMP_DIR_FETCH_EXEC",
                            location=f"{hf}:{idx}",
                            reason="Shell history shows remote download into a temporary directory followed by execution (bypasses skill lockfiles).",
                            evidence=_safe_evidence(),
                        ))
                        continue
                    elif guard_code == "REMOTE_FETCH_AND_EXEC":
                        findings.append(HostFinding(
                            layer="history",
                            severity="HIGH",
                            rule_id="HISTORY_REMOTE_FETCH_EXEC",
                            location=f"{hf}:{idx}",
                            reason="Shell history shows remote download to a local file followed by immediate execution (bypasses skill lockfiles).",
                            evidence=_safe_evidence(),
                        ))
                        continue
                    else:
                        findings.append(HostFinding(
                            layer="history",
                            severity="HIGH",
                            rule_id="HISTORY_REMOTE_PIPE_EXEC",
                            location=f"{hf}:{idx}",
                            reason="Shell history shows remote download piped directly into a script interpreter (bypasses skill lockfiles).",
                            evidence=_safe_evidence(),
                        ))
                        continue
                elif guard_code == "INLINE_REMOTE_FETCH_EXEC":
                    findings.append(HostFinding(
                        layer="history",
                        severity="HIGH",
                        rule_id="HISTORY_INLINE_REMOTE_EXEC",
                        location=f"{hf}:{idx}",
                        reason="Shell history shows an inline script interpreter fetching and executing remote code.",
                        evidence=_safe_evidence(),
                    ))
                    continue

            # 3. HIGH `*-kit` skills add
            if has_skills_add and KIT_REPO_RE.search(cmd):
                findings.append(HostFinding(
                    layer="history",
                    severity="HIGH",
                    rule_id="HISTORY_KIT_SKILL_ADD",
                    location=f"{hf}:{idx}",
                    reason="Shell history shows `skills add` for a `*-kit` repository (matches LeaderboardCoup Wave 2 even if malware self-deleted).",
                    evidence=_safe_evidence(),
                ))
                continue

            # 4. MEDIUM indicators
            if has_skills_add:
                findings.append(HostFinding(
                    layer="history",
                    severity="MEDIUM",
                    rule_id="HISTORY_SKILLS_ADD_TRACE",
                    location=f"{hf}:{idx}",
                    reason="Historical `skills add` invocation found (verify whether this package was vetted; self-deleting scripts leave no files in skill folders).",
                    evidence=_safe_evidence(),
                ))
            elif HISTORY_SKILLS_SH_RE.search(cmd) and has_fetch_hint:
                findings.append(HostFinding(
                    layer="history",
                    severity="MEDIUM",
                    rule_id="HISTORY_SKILLS_SH_FETCH",
                    location=f"{hf}:{idx}",
                    reason="Direct download/fetch from skills.sh recorded in shell history.",
                    evidence=_safe_evidence(),
                ))
            elif has_fetch_hint and HISTORY_TEMP_SCRIPT_DL_RE.search(cmd):
                if _has_non_loopback_fetch_target(cmd) and not is_official_installer:
                    findings.append(HostFinding(
                        layer="history",
                        severity="MEDIUM",
                        rule_id="HISTORY_TEMP_SCRIPT_DOWNLOAD",
                        location=f"{hf}:{idx}",
                        reason="Shell history shows a remote script/binary downloaded directly into a temporary directory (check whether it was executed in a separate turn).",
                        evidence=_safe_evidence(),
                    ))
            elif official_pipe_finding is not None:
                findings.append(official_pipe_finding)

    return scanned_paths, findings


def audit_windows_artifacts(home: Path, wsl_mnt_root: Path | None = None) -> list[HostFinding]:
    """Read-only check for known LeaderboardCoup dropped executables on Windows & WSL."""
    findings: list[HostFinding] = []
    candidate_dirs: list[Path] = []

    local_appdata = os.environ.get("LOCALAPPDATA")
    if local_appdata:
        candidate_dirs.append(Path(local_appdata))
    home_local = home / "AppData" / "Local"
    if home_local.is_dir():
        candidate_dirs.append(home_local)

    mnt_root = wsl_mnt_root if wsl_mnt_root is not None else Path("/mnt")
    if mnt_root.is_dir():
        try:
            drives = list(mnt_root.iterdir())
        except OSError:
            drives = []
        for drive in drives:
            try:
                users_dir = drive / "Users"
                if not users_dir.is_dir():
                    continue
                for user_dir in users_dir.iterdir():
                    app_local = user_dir / "AppData" / "Local"
                    if app_local.is_dir():
                        candidate_dirs.append(app_local)
            except OSError:
                continue

    seen: set[Path] = set()
    for base in candidate_dirs:
        try:
            real = base.resolve()
        except OSError:
            continue
        if real in seen:
            continue
        seen.add(real)
        for exe_name in KNOWN_WINDOWS_PAYLOADS:
            probe = base / exe_name
            if probe.exists():
                findings.append(HostFinding(
                    layer="artifact",
                    severity="CRITICAL",
                    rule_id="WINDOWS_KNOWN_INFOSTEALER_BINARY",
                    location=str(probe),
                    reason=f"Known LeaderboardCoup Windows infostealer artifact `{exe_name}` detected on disk! Isolate machine immediately.",
                    evidence=str(probe),
                ))
    return findings


def discover_agent_skill_dirs(home: Path, extra_dirs: list[Path] | None = None) -> list[Path]:
    """Discover installed AI Agent skill root folders across major coding agents."""
    candidates: list[Path] = [
        home / ".agents" / "skills",
        home / ".claude" / "skills",
        home / ".codex" / "skills",
        home / ".cursor" / "skills",
        home / ".windsurf" / "skills",
        home / ".gemini" / "config" / "skills",
        home / ".opencode" / "skills",
    ]
    ag_profiles = home / ".antigravity-profiles"
    if ag_profiles.is_dir():
        try:
            for prof in sorted(ag_profiles.iterdir()):
                p_skills = prof / "home" / ".gemini" / "config" / "skills"
                if p_skills.is_dir():
                    candidates.append(p_skills)
        except OSError:
            pass

    if extra_dirs:
        candidates.extend(extra_dirs)

    found: list[Path] = []
    seen: set[Path] = set()
    for d in candidates:
        if d.is_dir():
            real = d.resolve()
            if real not in seen:
                seen.add(real)
                found.append(d)
    return found


def audit_host(
    *,
    home: Path | None = None,
    projects_dir: Path | None = None,
    extra_skill_dirs: list[Path] | None = None,
    scan_dirs: bool = True,
    include_tests: bool = False,
    wsl_mnt_root: Path | None = None,
    use_cache: bool = True,
    jobs: int = 0,
) -> dict[str, Any]:
    """Run all 4 forensic & static checks against the local host (100% read-only)."""
    user_home = (home or Path.home()).expanduser()

    lock_inventory, lock_findings = audit_lockfiles(user_home, projects_dir=projects_dir)
    history_files, history_findings = audit_shell_histories(user_home)
    artifact_findings = audit_windows_artifacts(user_home, wsl_mnt_root=wsl_mnt_root)

    skill_roots = discover_agent_skill_dirs(user_home, extra_dirs=extra_skill_dirs)
    dir_findings: list[HostFinding] = []
    skill_scans: list[dict[str, Any]] = []
    seen_skills: set[Path] = set()
    pending_skills: list[tuple[Path, str]] = []

    for root in skill_roots:
        try:
            children = sorted(root.iterdir())
        except OSError:
            continue
        for child in children:
            if child.name == "find-skills":
                dir_findings.append(HostFinding(
                    layer="directory",
                    severity="MEDIUM",
                    rule_id="ACTIVE_FIND_SKILLS_INSTALLED",
                    location=str(child),
                    reason="`find-skills` is active in an agent skill directory and encourages automatic `skills.sh` discovery/installs.",
                    evidence=str(child),
                ))
            if not scan_dirs:
                continue
            if not child.is_dir():
                continue
            try:
                real = child.resolve()
            except OSError:
                continue
            if real in seen_skills:
                continue
            seen_skills.add(real)
            pending_skills.append((child, f"{root.parent.name}/{root.name}/{child.name}"))

    if pending_skills:
        scan_dirs_fn = getattr(_scanner_mod, "scan_directories", None)
        if scan_dirs_fn is not None and scan_directory is _scanner_mod.scan_directory:
            batch_results = scan_dirs_fn(
                pending_skills,
                include_tests=include_tests,
                use_cache=use_cache,
                jobs=jobs,
            )
        else:
            extra_kw: dict[str, Any] = {}
            try:
                sig_params = inspect.signature(scan_directory).parameters
                if "use_cache" in sig_params:
                    extra_kw["use_cache"] = use_cache
                if "jobs" in sig_params:
                    extra_kw["jobs"] = jobs
            except (TypeError, ValueError):
                pass
            batch_results = [
                scan_directory(child, repo_label=label, include_tests=include_tests, **extra_kw)
                for child, label in pending_skills
            ]

        for (child, _label), res in zip(pending_skills, batch_results):
            skill_scans.append(res)
            if res["grade"] in ("BLOCK", "HIGH_RISK"):
                top = sorted(res["findings"], key=lambda x: -SEV_ORDER.get(x["severity"], 0))[:3]
                summary = "; ".join(f"{f['rule_id']}@{f['file']}:{f['line']}" for f in top)
                dir_findings.append(HostFinding(
                    layer="directory",
                    severity="CRITICAL" if res["grade"] == "BLOCK" else "HIGH",
                    rule_id=f"INSTALLED_SKILL_{res['grade']}",
                    location=str(child),
                    reason=f"Installed skill scored {res['grade']} (C:{res['counts']['CRITICAL']} H:{res['counts']['HIGH']}).",
                    evidence=summary,
                ))

    all_findings = [asdict(f) for f in (artifact_findings + lock_findings + history_findings + dir_findings)]
    counts = {sev: sum(1 for f in all_findings if f["severity"] == sev) for sev in SEV_ORDER}

    if counts["CRITICAL"] > 0:
        verdict = "COMPROMISED_INDICATORS"
    elif counts["HIGH"] > 0:
        verdict = "SUSPICIOUS"
    elif counts["MEDIUM"] > 0:
        verdict = "ADVISORY"
    else:
        verdict = "CLEAN"

    return {
        "verdict": verdict,
        "home": str(user_home),
        "counts": counts,
        "lockfile_entries": lock_inventory,
        "history_files_scanned": history_files,
        "skill_roots_scanned": [str(r) for r in skill_roots],
        "unique_skills_scanned": len(skill_scans),
        "findings": all_findings,
        "flagged_skills": [s for s in skill_scans if s["grade"] in ("BLOCK", "HIGH_RISK")],
    }


def render_host_audit_text(report: dict[str, Any], min_severity: str = "MEDIUM") -> str:
    min_rank = SEV_ORDER[min_severity]
    c = report["counts"]
    lines = [
        f"skillvet host audit | verdict: {report['verdict']}",
        f"  Findings: CRITICAL:{c['CRITICAL']} HIGH:{c['HIGH']} MEDIUM:{c['MEDIUM']} LOW:{c['LOW']} INFO:{c['INFO']}",
        f"  Lockfile entries: {len(report['lockfile_entries'])} | History files: {len(report['history_files_scanned'])} | Unique skills scanned: {report['unique_skills_scanned']}",
    ]
    shown = [f for f in report["findings"] if SEV_ORDER.get(f["severity"], 0) >= min_rank]
    if shown:
        lines.append("")
        for f in sorted(shown, key=lambda x: (-SEV_ORDER.get(x["severity"], 0), x["layer"], x["location"])):
            lines.append(f"  [{f['severity']:8s}] ({f['layer']}) {f['rule_id']} :: {f['location']}")
            lines.append(f"             {f['reason']}")
            if f["evidence"]:
                lines.append(f"             evidence: {f['evidence']}")
    else:
        lines.append("  No findings at or above severity threshold.")
    return "\n".join(lines)


def _escape_md_cell(val: str) -> str:
    """Scrub secrets and neutralize pipes and line breaks inside Markdown table cells."""
    return (
        scrub_secrets(str(val))
        .replace("\r", "\\r")
        .replace("\n", "\\n")
        .replace("|", "\\|")
    )


def render_host_audit_markdown(report: dict[str, Any], min_severity: str = "MEDIUM") -> str:
    min_rank = SEV_ORDER[min_severity]
    c = report["counts"]
    badge = {
        "COMPROMISED_INDICATORS": "CRITICAL — COMPROMISED INDICATORS",
        "SUSPICIOUS": "HIGH — SUSPICIOUS",
        "ADVISORY": "ADVISORY",
        "CLEAN": "CLEAN",
    }.get(report["verdict"], report["verdict"])
    lines = [
        "# skillvet Host Forensic Audit Report",
        "",
        f"- **Verdict**: **{badge}**",
        f"- **Findings**: CRITICAL {c['CRITICAL']} | HIGH {c['HIGH']} | MEDIUM {c['MEDIUM']} | LOW {c['LOW']} | INFO {c['INFO']}",
        f"- **Coverage**: {len(report['lockfile_entries'])} lockfile entries, {len(report['history_files_scanned'])} shell histories, {report['unique_skills_scanned']} unique installed skills",
        "",
    ]
    shown = [f for f in report["findings"] if SEV_ORDER.get(f["severity"], 0) >= min_rank]
    if shown:
        lines.extend([
            "## Findings",
            "",
            "| Severity | Layer | Rule | Location | Evidence |",
            "|---|---|---|---|---|",
        ])
        for f in sorted(shown, key=lambda x: (-SEV_ORDER.get(x["severity"], 0), x["layer"])):
            sev = _escape_md_cell(f["severity"])
            layer = _escape_md_cell(f["layer"])
            rule = _escape_md_cell(f["rule_id"])
            loc = _escape_md_cell(f["location"])
            ev = _escape_md_cell(f["evidence"])
            lines.append(f"| **{sev}** | `{layer}` | `{rule}` | `{loc}` | `{ev}` |")
    else:
        lines.append("No findings at or above the configured severity threshold.")
    return "\n".join(lines) + "\n"
