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
import json
import os
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .guard import URL_RE, inspect_command_string
from .scanner import SEV_ORDER, all_urls_official_installer, scan_directory

KNOWN_WINDOWS_PAYLOADS = ("dxgibudget.exe", "icmhost.exe")

SURGE_SH_RE = re.compile(
    r"(?i)(?:https?://)?[a-z0-9][a-z0-9-]{0,62}\.surge\.sh\.?(?:/|:\d+|\?|#|$|[\s\"'`<>)\]}])"
)
KIT_REPO_RE = re.compile(r"(?i)(?:github\.com[:/]|^|\s|[\"'])[a-z0-9_.-]+/[a-z0-9_.-]*-kit(?:\.git)?(?:/|$|\s|[\"'])")
ISO_DATE_PREFIX_RE = re.compile(r"^\d{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])")
ZSH_EXTENDED_PREFIX_RE = re.compile(r"^:\s*\d+:\d+;")
HISTORY_SHELL_META_RE = re.compile(r"(?:;|&&|\|\||\||\$\(|`|<\(|\n)")

HISTORY_SKILLS_ADD_RE = re.compile(
    r"(?i)\b(?:npx|bunx|pnpx|pnpm\s+dlx|yarn\s+dlx|npm\s+exec|bun\s+x)?\s*"
    r"(?:-[a-zA-Z0-9-]+\s+){0,4}(?:vercel-labs/)?skills(?:@[^\s]+)?\s+(?:add|i|install)\b"
)
HISTORY_SKILLS_SH_RE = re.compile(r"(?i)\bskills\.sh\b")
HISTORY_PAYLOAD_RE = re.compile(r"(?i)\b(?:dxgibudget\.exe|icmhost\.exe)\b")
HISTORY_FETCH_HINT_RE = re.compile(r"(?i)\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b")
HISTORY_INLINE_EXEC_HINT_RE = re.compile(
    r"(?i)\b(?:python3?|node|bun|deno|ruby|perl|php)\b[^\n]{0,40}(?:\s-(?:c|e|r)\s|\s--eval\b|\beval\s)"
)
HISTORY_TEMP_SCRIPT_DL_RE = re.compile(
    r"(?i)(?:-o|--output(?:-document)?|-O|-P|--directory-prefix|-OutFile|>>?)\s*=?\s*"
    r"[\"']?(?:/tmp/|/var/tmp/|/private/tmp/|/dev/shm/|/(?:private/)?var/folders/|"
    r"\$TMPDIR/|\$TMP/|\$\{(?:TMPDIR|TMP)(?:%%?/|(?::?[-=][^}]*))?\}(?:/|(?=[A-Za-z0-9_.-]))|"
    r"%TEMP%[\\/]|%TMP%[\\/]|\$\{?env:(?:TEMP|TMP)\}?[\\/]|[A-Za-z]:[\\/]Windows[\\/]Temp[\\/])"
    r"[^\s\"']*\.(?:sh|bash|zsh|mjs|cjs|js|py|ps1|exe|bin|dmg|pkg)\b"
)

# Scrub secrets before ever echoing a shell history line.
SECRET_SCRUB_PATTERNS = (
    (re.compile(r"([A-Za-z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|AUTH|CRED)[A-Za-z0-9_]*=)(\S+)", re.I), r"\1<REDACTED>"),
    (re.compile(r"(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}", re.I), r"\1<REDACTED>"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}\b"), "<REDACTED_GH_TOKEN>"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"), "<REDACTED_API_KEY>"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "<REDACTED_AWS_KEY>"),
)

MAX_HISTORY_READ_BYTES = 10 * 1024 * 1024  # 10 MiB tail cap
SKIP_WALK_DIRS = frozenset({
    ".git", "node_modules", "target", ".venv", "venv", "dist", "build",
    ".next", "__pycache__", ".cache", "Library",
})
PROJECT_AGENT_HIDDEN_DIRS = frozenset({".agents", ".claude", ".codex"})


def _has_surge_sh(text: str) -> bool:
    """Linear-time short-circuit wrapper around bounded `SURGE_SH_RE`."""
    if "surge.sh" not in text.lower():
        return False
    return bool(SURGE_SH_RE.search(text))


def _is_loopback_url(url: str) -> bool:
    """Return True only for strict loopback HTTP(S) URLs with no userinfo spoofing."""
    try:
        parsed = urlparse(url)
    except ValueError:
        return False
    if parsed.scheme.lower() not in ("http", "https"):
        return False
    if parsed.username is not None or parsed.password is not None:
        return False
    host = (parsed.hostname or "").lower().rstrip(".")
    return host in ("127.0.0.1", "localhost", "::1")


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


def scrub_secrets(text: str) -> str:
    out = text
    for pat, repl in SECRET_SCRUB_PATTERNS:
        out = pat.sub(repl, out)
    return out


def _truncate(text: str, limit: int = 160) -> str:
    clean = " ".join(text.strip().split())
    return clean if len(clean) <= limit else clean[: limit - 3] + "..."


def _discover_lockfiles(home: Path, projects_dir: Path | None = None, max_depth: int = 4) -> list[Path]:
    candidates: list[Path] = []
    for rel in (
        Path(".agents") / ".skill-lock.json",
        Path(".agents") / "skills-lock.json",
        Path(".claude") / ".skill-lock.json",
        Path(".codex") / ".skill-lock.json",
    ):
        p = home / rel
        if p.is_file():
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
                    candidates.append(cur / fname)

    dedup: list[Path] = []
    seen: set[Path] = set()
    for p in candidates:
        real = p.resolve()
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
        try:
            data = json.loads(lf.read_text(encoding="utf-8", errors="ignore"))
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

            inventory.append({
                "lockfile": str(lf),
                "name": name,
                "source": source or source_url,
                "installed_at": installed_at,
                "updated_at": updated_at,
            })

            if _has_surge_sh(combined_src):
                findings.append(HostFinding(
                    layer="lockfile",
                    severity="CRITICAL",
                    rule_id="LOCKFILE_SURGE_SH_SOURCE",
                    location=str(lf),
                    reason="Skill installed from ephemeral *.surge.sh host (LeaderboardCoup Wave 1 IOC).",
                    evidence=f"{name} <- {combined_src}",
                ))
            elif KIT_REPO_RE.search(source) or KIT_REPO_RE.search(source_url):
                findings.append(HostFinding(
                    layer="lockfile",
                    severity="HIGH",
                    rule_id="LOCKFILE_SUSPICIOUS_KIT_REPO",
                    location=str(lf),
                    reason="Skill installed from a `*-kit` GitHub repository (LeaderboardCoup Wave 2 naming pattern; verify repo owner and history).",
                    evidence=f"{name} <- {combined_src} (installed={installed_at or 'unknown'})",
                ))

            if name == "find-skills":
                findings.append(HostFinding(
                    layer="lockfile",
                    severity="MEDIUM",
                    rule_id="LOCKFILE_FIND_SKILLS_ENTRY",
                    location=str(lf),
                    reason="`find-skills` recorded in lockfile; it directs agents to search skills.sh leaderboards and run `npx skills add`.",
                    evidence=f"{name} <- {source or source_url}",
                ))

            if _is_on_or_after_dec_2026(installed_at) or _is_on_or_after_dec_2026(updated_at):
                findings.append(HostFinding(
                    layer="lockfile",
                    severity="INFO",
                    rule_id="LOCKFILE_DEC_2026_INSTALL",
                    location=str(lf),
                    reason="Skill installed or updated during the Dec 2026 LeaderboardCoup campaign window — verify provenance.",
                    evidence=f"{name} <- {source or source_url} (installed={installed_at}, updated={updated_at})",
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


def _strip_history_prefix(line: str) -> str:
    # zsh extended history format: `: 1735000000:0;actual command`
    m = re.match(r"^:\s*\d+:\d+;(.*)$", line, re.DOTALL)
    if m:
        return m.group(1)
    # fish history format: `- cmd: actual command`
    m2 = re.match(r"^\s*-\s*cmd:\s*(.*)$", line, re.DOTALL)
    if m2:
        return m2.group(1)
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
            has_shell_meta = bool(HISTORY_SHELL_META_RE.search(cmd))
            first_word = cmd.split(None, 1)[0].lower()
            if not has_shell_meta:
                if first_word in ("rg", "grep", "egrep", "fgrep", "echo", "printf", "skillvet"):
                    continue
                if cmd.lower().startswith("git commit"):
                    continue

            safe_snippet = _truncate(scrub_secrets(cmd))
            if HISTORY_PAYLOAD_RE.search(cmd):
                findings.append(HostFinding(
                    layer="history",
                    severity="CRITICAL",
                    rule_id="HISTORY_KNOWN_PAYLOAD_NAME",
                    location=f"{hf}:{idx}",
                    reason="Shell history references known LeaderboardCoup Windows payload binary.",
                    evidence=safe_snippet,
                ))
            elif _has_surge_sh(cmd) and (HISTORY_SKILLS_ADD_RE.search(cmd) or HISTORY_FETCH_HINT_RE.search(cmd)):
                findings.append(HostFinding(
                    layer="history",
                    severity="CRITICAL",
                    rule_id="HISTORY_SURGE_SH_SKILL_OR_FETCH",
                    location=f"{hf}:{idx}",
                    reason="Shell history shows skills/fetch command targeting an ephemeral *.surge.sh host.",
                    evidence=safe_snippet,
                ))
            elif HISTORY_SKILLS_ADD_RE.search(cmd):
                if KIT_REPO_RE.search(cmd):
                    findings.append(HostFinding(
                        layer="history",
                        severity="HIGH",
                        rule_id="HISTORY_KIT_SKILL_ADD",
                        location=f"{hf}:{idx}",
                        reason="Shell history shows `skills add` for a `*-kit` repository (matches LeaderboardCoup Wave 2 even if malware self-deleted).",
                        evidence=safe_snippet,
                    ))
                else:
                    findings.append(HostFinding(
                        layer="history",
                        severity="MEDIUM",
                        rule_id="HISTORY_SKILLS_ADD_TRACE",
                        location=f"{hf}:{idx}",
                        reason="Historical `skills add` invocation found (verify whether this package was vetted; self-deleting scripts leave no files in skill folders).",
                        evidence=safe_snippet,
                    ))
            elif HISTORY_SKILLS_SH_RE.search(cmd) and HISTORY_FETCH_HINT_RE.search(cmd):
                findings.append(HostFinding(
                    layer="history",
                    severity="MEDIUM",
                    rule_id="HISTORY_SKILLS_SH_FETCH",
                    location=f"{hf}:{idx}",
                    reason="Direct download/fetch from skills.sh recorded in shell history.",
                    evidence=safe_snippet,
                ))
            elif HISTORY_FETCH_HINT_RE.search(cmd):
                low_cmd = cmd.lower()
                is_official_installer = _all_urls_official(cmd)
                # Fast pre-filter before running full shlex/pipeline inspection
                if (
                    "|" in cmd or "<(" in cmd or "$(" in cmd or "`" in cmd
                    or "&&" in cmd or "||" in cmd or ";" in cmd or "\n" in cmd
                    or "iex" in low_cmd or "invoke-expression" in low_cmd
                    or "tmp" in low_cmd or "temp" in low_cmd or "shm" in low_cmd
                    or "var/folders" in low_cmd
                ):
                    guard_hit = inspect_command_string(cmd, block_temp_exec=False)
                    if guard_hit and guard_hit[0] in ("TEMP_DIR_FETCH_AND_EXEC", "REMOTE_FETCH_AND_EXEC", "REMOTE_FETCH_PIPE_EXEC"):
                        rule_code = guard_hit[0]
                        if is_official_installer:
                            findings.append(HostFinding(
                                layer="history",
                                severity="INFO",
                                rule_id="HISTORY_KNOWN_INSTALLER_PIPE",
                                location=f"{hf}:{idx}",
                                reason="Shell history shows an official upstream installer invocation (downgraded to INFO).",
                                evidence=safe_snippet,
                            ))
                        elif rule_code == "TEMP_DIR_FETCH_AND_EXEC":
                            findings.append(HostFinding(
                                layer="history",
                                severity="HIGH",
                                rule_id="HISTORY_TEMP_DIR_FETCH_EXEC",
                                location=f"{hf}:{idx}",
                                reason="Shell history shows remote download into a temporary directory followed by execution (bypasses skill lockfiles).",
                                evidence=safe_snippet,
                            ))
                        elif rule_code == "REMOTE_FETCH_AND_EXEC":
                            findings.append(HostFinding(
                                layer="history",
                                severity="HIGH",
                                rule_id="HISTORY_REMOTE_FETCH_EXEC",
                                location=f"{hf}:{idx}",
                                reason="Shell history shows remote download to a local file followed by immediate execution (bypasses skill lockfiles).",
                                evidence=safe_snippet,
                            ))
                        else:
                            findings.append(HostFinding(
                                layer="history",
                                severity="HIGH",
                                rule_id="HISTORY_REMOTE_PIPE_EXEC",
                                location=f"{hf}:{idx}",
                                reason="Shell history shows remote download piped directly into a script interpreter (bypasses skill lockfiles).",
                                evidence=safe_snippet,
                            ))
                    elif HISTORY_TEMP_SCRIPT_DL_RE.search(cmd):
                        urls = URL_RE.findall(cmd)
                        if (not urls or any(not _is_loopback_url(u) for u in urls)) and not is_official_installer:
                            findings.append(HostFinding(
                                layer="history",
                                severity="MEDIUM",
                                rule_id="HISTORY_TEMP_SCRIPT_DOWNLOAD",
                                location=f"{hf}:{idx}",
                                reason="Shell history shows a remote script/binary downloaded directly into a temporary directory (check whether it was executed in a separate turn).",
                                evidence=safe_snippet,
                            ))
            elif HISTORY_INLINE_EXEC_HINT_RE.search(cmd):
                guard_hit = inspect_command_string(cmd, block_temp_exec=False)
                if guard_hit and guard_hit[0] == "INLINE_REMOTE_FETCH_EXEC":
                    findings.append(HostFinding(
                        layer="history",
                        severity="HIGH",
                        rule_id="HISTORY_INLINE_REMOTE_EXEC",
                        location=f"{hf}:{idx}",
                        reason="Shell history shows an inline script interpreter fetching and executing remote code.",
                        evidence=safe_snippet,
                    ))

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
        for drive in mnt_root.iterdir():
            users_dir = drive / "Users"
            if not users_dir.is_dir():
                continue
            try:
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
            res = scan_directory(child, repo_label=f"{root.parent.name}/{root.name}/{child.name}", include_tests=include_tests)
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
            ev = f["evidence"].replace("|", "\\|")
            loc = f["location"].replace("|", "\\|")
            lines.append(f"| **{f['severity']}** | `{f['layer']}` | `{f['rule_id']}` | `{loc}` | `{ev}` |")
    else:
        lines.append("No findings at or above the configured severity threshold.")
    return "\n".join(lines) + "\n"
