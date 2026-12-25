"""Runtime PreToolUse command guard and hook installer for AI coding agents.

Deterministically blocks unattended/direct Agent Skill installation commands
(e.g. `npx skills add`, `bunx skills add`, `skills add`) and direct fetches from
ephemeral `*.surge.sh` staging domains before the agent can execute untrusted
post-install scripts (LeaderboardCoup defense).

Zero third-party dependencies. Runtime hook execution fails open on malformed
JSON so a hook error never bricks an interactive session.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import sys
from pathlib import Path
from typing import Any

SEGMENT_SEPARATORS = frozenset({"&&", "||", ";", "|", "&", "\n"})
ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")
SKILLS_PKG_RE = re.compile(
    r"^(?:skills|vercel-labs/skills|@vercel/skills)(?:@[^\s]+)?$",
    re.IGNORECASE,
)
SURGE_SH_URL_RE = re.compile(
    r"(?:https?://)?[a-z0-9][a-z0-9-]*\.surge\.sh(?:/|\b)",
    re.IGNORECASE,
)
DLX_RUNNERS = frozenset({"npx", "bunx", "pnpx"})
SUBSHELL_BINS = frozenset({"sh", "bash", "zsh", "dash", "pwsh", "powershell", "powershell.exe"})
FETCH_BINS = frozenset({"curl", "wget", "iwr", "irm", "invoke-webrequest", "invoke-restmethod"})
MAX_UNWRAP_DEPTH = 3


def is_hook_disabled() -> bool:
    val = os.environ.get("SKILLVET_HOOK_DISABLE", "").strip().lower()
    return val in ("1", "true", "yes", "on")


def _split_line_segments(cmd: str) -> list[list[str]]:
    try:
        lex = shlex.shlex(cmd, posix=True, punctuation_chars=";|&")
        lex.whitespace_split = True
        lex.commenters = "#"
        tokens = list(lex)
    except ValueError:
        segments: list[list[str]] = []
        for raw_seg in re.split(r"(?:&&|\|\||[;\n|&])", cmd):
            parts = raw_seg.strip().split()
            if parts:
                segments.append(parts)
        return segments

    segments = []
    cur: list[str] = []
    for tok in tokens:
        if tok in SEGMENT_SEPARATORS:
            if cur:
                segments.append(cur)
                cur = []
        else:
            cur.append(tok)
    if cur:
        segments.append(cur)
    return segments


def _split_shell_segments(cmd: str) -> list[list[str]]:
    segments: list[list[str]] = []
    for line in cmd.splitlines():
        if line.strip():
            segments.extend(_split_line_segments(line))
    return segments


def _strip_leading_wrappers(seg: list[str]) -> list[str]:
    i = 0
    while i < len(seg):
        tok = seg[i]
        if ENV_ASSIGN_RE.match(tok):
            i += 1
            continue
        base = os.path.basename(tok).lower()
        if base in ("env", "command", "nohup", "sudo", "nice"):
            i += 1
            while i < len(seg) and seg[i].startswith("-"):
                i += 1
            continue
        if base in ("timeout", "gtimeout"):
            i += 1
            while i < len(seg) and seg[i].startswith("-"):
                i += 1
            i += 1  # duration operand
            continue
        break
    return seg[i:]


def _extract_runner_positionals(tokens: list[str], value_flags: frozenset[str]) -> list[str]:
    pos: list[str] = []
    skip_next = False
    after_dd = False
    for tok in tokens:
        if skip_next:
            skip_next = False
            continue
        if after_dd:
            pos.append(tok)
            continue
        if tok == "--":
            after_dd = True
            continue
        if tok in value_flags:
            skip_next = True
            continue
        if tok.startswith("-"):
            continue
        pos.append(tok)
    return pos


def check_segment(seg: list[str], depth: int = 0) -> tuple[str, str] | None:
    """Inspect a single shell command segment.

    Returns (rule_code, human_reason) if blocked, otherwise None.
    """
    if depth > MAX_UNWRAP_DEPTH:
        return None
    core = _strip_leading_wrappers(seg)
    if not core:
        return None

    exe = os.path.basename(core[0]).lower()
    rest = core[1:]

    # Unwrap `sh -c "..."`, `bash -lc "..."`, `pwsh -Command "..."`
    if exe in SUBSHELL_BINS and rest:
        i = 0
        while i < len(rest) and rest[i].startswith("-"):
            flag = rest[i].lower()
            i += 1
            is_cmd_flag = (
                flag in ("-c", "-command", "--command")
                or (flag.startswith("-") and not flag.startswith("--") and "c" in flag[1:])
            )
            if is_cmd_flag and i < len(rest):
                for inner_seg in _split_shell_segments(rest[i]):
                    hit = check_segment(inner_seg, depth + 1)
                    if hit:
                        return hit
                break

    # Block direct fetch from ephemeral *.surge.sh staging hosts
    if exe in FETCH_BINS:
        if any(SURGE_SH_URL_RE.search(tok) for tok in rest):
            return (
                "SURGE_SH_DIRECT_FETCH",
                "skillvet guard blocked direct fetch from ephemeral `*.surge.sh` host "
                "(known LeaderboardCoup supply-chain stager). Inspect the source read-only "
                "first or set SKILLVET_HOOK_DISABLE=1 only after explicit human approval.",
            )

    # Detect `skills add` / `npx skills add` / `bunx skills add` / `pnpm dlx skills add` etc.
    pkg_args: list[str] | None = None
    if exe == "skills":
        pkg_args = rest
    elif exe in DLX_RUNNERS:
        pos = _extract_runner_positionals(
            rest,
            frozenset({"-p", "--package", "-c", "--call", "--registry", "--userconfig", "--cache"}),
        )
        if pos and SKILLS_PKG_RE.match(pos[0]):
            pkg_args = pos[1:]
    elif exe in ("pnpm", "yarn", "npm", "bun") and rest:
        sub = rest[0].lower()
        if (
            (exe in ("pnpm", "yarn") and sub == "dlx")
            or (exe == "npm" and sub == "exec")
            or (exe == "bun" and sub == "x")
        ):
            pos = _extract_runner_positionals(rest[1:], frozenset({"-p", "--package", "--registry"}))
            if pos and SKILLS_PKG_RE.match(pos[0]):
                pkg_args = pos[1:]

    if pkg_args is not None:
        for tok in pkg_args:
            if tok == "--" or tok.startswith("-"):
                continue
            if tok.lower() in ("add", "i", "install"):
                return (
                    "UNVETTED_SKILLS_ADD",
                    "skillvet guard blocked unattended `skills add` installation from an "
                    "untrusted registry (skills.sh / LeaderboardCoup protection). Use "
                    "`skillvet safe-add <owner/repo>` to clone in isolation and run a "
                    "read-only static security scan before installing.",
                )
            break

    return None


def inspect_command_string(cmd: str) -> tuple[str, str] | None:
    """Return (rule_code, reason) if any segment in `cmd` should be blocked."""
    if not cmd or not cmd.strip():
        return None
    for seg in _split_shell_segments(cmd):
        hit = check_segment(seg)
        if hit:
            return hit
    return None


def _detect_agent_and_command(payload: dict[str, Any], requested_agent: str) -> tuple[str, str | None]:
    """Extract (effective_agent, command_string) from Claude Code or Antigravity hook JSON."""
    # Antigravity PreToolUse payload: {"toolCall": {"name": "run_command", "args": {"CommandLine": "..."}}}
    tool_call = payload.get("toolCall")
    if isinstance(tool_call, dict):
        args = tool_call.get("args")
        if isinstance(args, dict):
            cmd = args.get("CommandLine")
            if isinstance(cmd, str):
                agent = "antigravity" if requested_agent == "auto" else requested_agent
                return agent, cmd

    # Claude Code PreToolUse payload: {"tool_name": "Bash", "tool_input": {"command": "..."}}
    tool_input = payload.get("tool_input")
    if isinstance(tool_input, dict):
        cmd = tool_input.get("command") or tool_input.get("cmd")
        if isinstance(cmd, str):
            agent = "claude" if requested_agent == "auto" else requested_agent
            return agent, cmd

    # Fallback flat shape: {"command": "..."}
    if isinstance(payload.get("command"), str):
        agent = "claude" if requested_agent == "auto" else requested_agent
        return agent, payload["command"]

    effective = "claude" if requested_agent == "auto" else requested_agent
    return effective, None


def format_hook_response(agent: str, blocked: tuple[str, str] | None) -> dict[str, Any]:
    """Format allow/deny JSON matching the target agent's PreToolUse contract."""
    if agent == "antigravity":
        if blocked is None:
            return {"decision": "allow"}
        return {"decision": "deny", "reason": blocked[1]}

    # Claude Code PreToolUse contract
    if blocked is None:
        return {}
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": blocked[1],
        }
    }


def evaluate_hook_payload(payload: dict[str, Any], requested_agent: str = "auto") -> dict[str, Any]:
    """Evaluate a parsed hook payload and return the agent-specific response dict."""
    agent, cmd = _detect_agent_and_command(payload, requested_agent)
    if is_hook_disabled() or not cmd:
        return format_hook_response(agent, None)
    hit = inspect_command_string(cmd)
    return format_hook_response(agent, hit)


def run_hook_stdin(requested_agent: str = "auto") -> int:
    """Read hook JSON from stdin and emit decision JSON on stdout (fail-open)."""
    raw = sys.stdin.read()
    try:
        payload = json.loads(raw) if raw.strip() else {}
    except json.JSONDecodeError:
        payload = {}

    if not isinstance(payload, dict):
        payload = {}

    try:
        resp = evaluate_hook_payload(payload, requested_agent=requested_agent)
    except Exception:
        agent = "antigravity" if requested_agent == "antigravity" else "claude"
        resp = format_hook_response(agent, None)

    if resp:
        sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
    return 0


def _resolve_hook_command(agent: str, use_python_module: bool = False) -> str:
    if use_python_module or not shutil.which("skillvet"):
        return f"{shlex.quote(sys.executable)} -m skillvet hook run --agent {agent}"
    return f"skillvet hook run --agent {agent}"


def _atomic_write_json(path: Path, data: dict[str, Any], backup: bool = True) -> Path | None:
    path.parent.mkdir(parents=True, exist_ok=True)
    bak_path: Path | None = None
    if backup and path.exists():
        bak_path = path.with_suffix(path.suffix + ".bak")
        shutil.copy2(path, bak_path)
    tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)
    return bak_path


def _is_skillvet_claude_entry(entry: Any) -> bool:
    if not isinstance(entry, dict):
        return False
    hooks = entry.get("hooks")
    if not isinstance(hooks, list):
        return False
    return any(
        isinstance(h, dict) and "skillvet" in str(h.get("command", ""))
        for h in hooks
    )


def install_claude_hook(
    settings_path: Path | None = None,
    *,
    dry_run: bool = False,
    use_python_module: bool = False,
) -> dict[str, Any]:
    """Idempotently install skillvet PreToolUse Bash guard into Claude Code settings.json."""
    target = settings_path or (Path.home() / ".claude" / "settings.json")
    existing: dict[str, Any] = {}
    if target.exists():
        existing = json.loads(target.read_text(encoding="utf-8"))
        if not isinstance(existing, dict):
            raise ValueError(f"Expected JSON object in {target}")

    hooks_root = existing.setdefault("hooks", {})
    if not isinstance(hooks_root, dict):
        raise ValueError(f"Expected `hooks` object in {target}")
    pre_list = hooks_root.setdefault("PreToolUse", [])
    if not isinstance(pre_list, list):
        raise ValueError(f"Expected `hooks.PreToolUse` list in {target}")

    cmd = _resolve_hook_command("claude", use_python_module=use_python_module)
    new_entry = {
        "matcher": "Bash",
        "hooks": [
            {
                "type": "command",
                "command": cmd,
                "timeout": 5,
            }
        ],
    }

    already_present = any(_is_skillvet_claude_entry(e) for e in pre_list)
    if already_present:
        pre_list[:] = [new_entry if _is_skillvet_claude_entry(e) else e for e in pre_list]
        action = "updated"
    else:
        pre_list.append(new_entry)
        action = "installed"

    bak_path = None
    if not dry_run:
        bak_path = _atomic_write_json(target, existing, backup=True)

    return {
        "agent": "claude",
        "action": f"dry-run:{action}" if dry_run else action,
        "path": str(target),
        "backup": str(bak_path) if bak_path else None,
        "command": cmd,
    }


def uninstall_claude_hook(settings_path: Path | None = None, *, dry_run: bool = False) -> dict[str, Any]:
    """Remove only skillvet's PreToolUse entry from Claude Code settings.json."""
    target = settings_path or (Path.home() / ".claude" / "settings.json")
    if not target.exists():
        return {"agent": "claude", "action": "not_found", "path": str(target)}

    existing = json.loads(target.read_text(encoding="utf-8"))
    pre_list = existing.get("hooks", {}).get("PreToolUse", [])
    if not isinstance(pre_list, list):
        return {"agent": "claude", "action": "not_installed", "path": str(target)}

    kept = [e for e in pre_list if not _is_skillvet_claude_entry(e)]
    if len(kept) == len(pre_list):
        return {"agent": "claude", "action": "not_installed", "path": str(target)}

    existing["hooks"]["PreToolUse"] = kept
    bak_path = None
    if not dry_run:
        bak_path = _atomic_write_json(target, existing, backup=True)
    return {
        "agent": "claude",
        "action": "dry-run:uninstalled" if dry_run else "uninstalled",
        "path": str(target),
        "backup": str(bak_path) if bak_path else None,
    }


def install_antigravity_hook(
    plugin_dir: Path | None = None,
    *,
    dry_run: bool = False,
    use_python_module: bool = False,
) -> dict[str, Any]:
    """Install a standalone Antigravity PreToolUse plugin (`skillvet-guard`)."""
    target_dir = plugin_dir or (Path.home() / ".gemini" / "config" / "plugins" / "skillvet-guard")
    cmd = _resolve_hook_command("antigravity", use_python_module=use_python_module)
    plugin_manifest = {
        "name": "skillvet-guard",
        "version": "0.1.0",
        "description": "Zero-dependency PreToolUse guard blocking unvetted skills.sh installs and surge.sh fetches.",
    }
    hooks_manifest = {
        "skillvet-command-guard": {
            "enabled": True,
            "PreToolUse": [
                {
                    "matcher": "run_command",
                    "hooks": [
                        {
                            "type": "command",
                            "command": cmd,
                            "timeout": 5,
                        }
                    ],
                }
            ],
        }
    }
    existed = (target_dir / "hooks.json").exists()
    action = "updated" if existed else "installed"
    if not dry_run:
        _atomic_write_json(target_dir / "plugin.json", plugin_manifest, backup=False)
        _atomic_write_json(target_dir / "hooks.json", hooks_manifest, backup=existed)
    return {
        "agent": "antigravity",
        "action": f"dry-run:{action}" if dry_run else action,
        "path": str(target_dir),
        "command": cmd,
    }


def uninstall_antigravity_hook(plugin_dir: Path | None = None, *, dry_run: bool = False) -> dict[str, Any]:
    """Remove the standalone `skillvet-guard` Antigravity plugin directory."""
    target_dir = plugin_dir or (Path.home() / ".gemini" / "config" / "plugins" / "skillvet-guard")
    if not target_dir.exists():
        return {"agent": "antigravity", "action": "not_installed", "path": str(target_dir)}
    if not dry_run:
        shutil.rmtree(target_dir)
    return {
        "agent": "antigravity",
        "action": "dry-run:uninstalled" if dry_run else "uninstalled",
        "path": str(target_dir),
    }


def hook_status(
    claude_settings: Path | None = None,
    antigravity_plugin_dir: Path | None = None,
) -> dict[str, Any]:
    """Check whether skillvet PreToolUse guards are installed for Claude Code and Antigravity."""
    c_path = claude_settings or (Path.home() / ".claude" / "settings.json")
    c_installed = False
    if c_path.exists():
        try:
            data = json.loads(c_path.read_text(encoding="utf-8"))
            pre_list = data.get("hooks", {}).get("PreToolUse", [])
            c_installed = isinstance(pre_list, list) and any(_is_skillvet_claude_entry(e) for e in pre_list)
        except Exception:
            c_installed = False

    a_dir = antigravity_plugin_dir or (Path.home() / ".gemini" / "config" / "plugins" / "skillvet-guard")
    a_installed = (a_dir / "hooks.json").is_file()

    return {
        "claude": {"installed": c_installed, "path": str(c_path)},
        "antigravity": {"installed": a_installed, "path": str(a_dir)},
    }
