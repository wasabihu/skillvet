"""Runtime PreToolUse command guard and hook installer for AI coding agents.

Deterministically blocks unattended/direct Agent Skill installation commands
(e.g. `npx skills add`, `bunx skills add`, `skills add`), direct fetches from
ephemeral `*.surge.sh` staging domains, remote download-and-pipe-to-shell
commands (`curl ... | sh`, `bash <(curl ...)`, `iex (irm ...)`), and
fetch-to-temp-dir-then-execute chains (`curl -o /tmp/a.sh && sh /tmp/a.sh`).

An optional strict mode (`--block-temp-exec` / `SKILLVET_BLOCK_TEMP_EXEC=1`)
additionally blocks executing scripts/binaries directly out of temporary
directories across separate turns, emulating a `noexec` `/tmp` guard on macOS
and Windows.

Zero third-party dependencies. Runtime hook execution fails open on malformed
JSON so a hook error never bricks an interactive session.
"""

from __future__ import annotations

import json
import os
import posixpath
import re
import shlex
import shutil
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from . import __version__

SEGMENT_SEPARATORS = frozenset({"&&", "||", ";", "|", "&", "\n"})
CHAIN_BREAKERS = frozenset({"&&", "||", ";", "&", "\n"})
ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")
VAR_ASSIGN_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$")
MKTEMP_ASSIGN_VAL_RE = re.compile(r"^(?:\$\(|`)\s*(?:(?:\S*[\\/])?mktemp)\b", re.IGNORECASE)
SHELL_DECL_KEYWORDS = frozenset({"local", "export", "readonly", "declare", "typeset"})
SKILLS_PKG_RE = re.compile(
    r"^(?:skills|vercel-labs/skills|@vercel/skills)(?:@[^\s]+)?$",
    re.IGNORECASE,
)
SURGE_SH_URL_RE = re.compile(
    r"(?:https?://)?[a-z0-9][a-z0-9-]*\.surge\.sh(?:/|\b)",
    re.IGNORECASE,
)
URL_RE = re.compile(r"https?://[^\s'\"`<>)]+", re.IGNORECASE)
LOOPBACK_URL_RE = re.compile(
    r"^https?://(?:localhost|127(?:\.\d{1,3}){3}|\[::1\]|0\.0\.0\.0)(?::\d+)?(?:/|$)",
    re.IGNORECASE,
)
TEMP_DIR_EXACT_RE = re.compile(
    r"^(?:/tmp|/var/tmp|/private/tmp|/dev/shm|"
    r"/(?:private/)?var/folders/[A-Za-z0-9_+-]+/[A-Za-z0-9_+-]+(?:/T)?|"
    r"\$TMPDIR|\$TMP|\$\{(?:TMPDIR|TMP)(?:%%?/|(?::?[-=][^}]*))?\}|"
    r"%TEMP%|%TMP%|\$\{?env:(?:TEMP|TMP)\}?|"
    r"[A-Za-z]:[\\/]Windows[\\/]Temp|"
    r"[A-Za-z]:[\\/]Users[\\/][^\\/]+[\\/]AppData[\\/]Local[\\/]Temp)[\\/]?$",
    re.IGNORECASE,
)
TEMP_DIR_PATH_RE = re.compile(
    r"^(?:/tmp/|/var/tmp/|/private/tmp/|/dev/shm/|"
    r"/(?:private/)?var/folders/|"
    r"\$TMPDIR/|\$TMP/|\$\{(?:TMPDIR|TMP)(?:%%?/|(?::?[-=][^}]*))?\}(?:/|[^\s/]+)|"
    r"%TEMP%[\\/]|%TMP%[\\/]|\$\{?env:(?:TEMP|TMP)\}?[\\/]|"
    r"[A-Za-z]:[\\/]Windows[\\/]Temp[\\/]|"
    r"[A-Za-z]:[\\/]Users[\\/][^\\/]+[\\/]AppData[\\/]Local[\\/]Temp[\\/])",
    re.IGNORECASE,
)
WIN_PATH_BSLASH_RE = re.compile(
    r"(?i)(?:%TEMP%|%TMP%|\$\{?env:(?:TEMP|TMP)\}?|"
    r"[A-Za-z]:\\Windows\\Temp|"
    r"[A-Za-z]:\\Users\\[^\\\s\"']+\\AppData\\Local\\Temp)\\|(?<=[\s;&|(])\.\\"
)
DLX_RUNNERS = frozenset({"npx", "bunx", "pnpx"})
SUBSHELL_BINS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "ash", "fish", "pwsh", "powershell", "powershell.exe"})
SHELL_PIPE_SINKS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "ash", "fish", "pwsh", "powershell", "powershell.exe", "iex", "invoke-expression"})
RUNTIME_PIPE_SINKS = frozenset({"python", "python3", "node", "deno", "bun", "perl", "ruby", "php"})
SCRIPT_EXECUTORS = SHELL_PIPE_SINKS | RUNTIME_PIPE_SINKS | frozenset({"source", ".", "exec", "eval"})
# `$(curl ...)` / `` `wget ...` `` command substitution feeding an executor (e.g. `bash -c "$(curl ...)"`)
FETCH_SUBST_RE = re.compile(
    r"(?:\$\(|`)\s*(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+)*(?:sudo\s+|command\s+|env\s+)*"
    r"(?:\S*[\\/])?(?:curl|wget|fetch|irm|iwr|invoke-webrequest|invoke-restmethod)(?:\.exe)?\b",
    re.IGNORECASE,
)
FETCH_BINS = frozenset({"curl", "wget", "iwr", "irm", "invoke-webrequest", "invoke-restmethod", "fetch"})
RUNTIME_INLINE_FLAGS = frozenset({"-c", "-e", "--eval", "-p", "--print", "-m", "-n"})
MAX_UNWRAP_DEPTH = 3
MAX_MKTEMP_ALIAS_HOPS = 5
PIPE_SUBSHELL_STDIN_EXEC_RE = re.compile(
    r"(?i)(?:\b(?:cat|tee|dd)\b|/dev/stdin\b|/dev/fd/0\b|/proc/self/fd/0\b|\bread\b|\beval\b|\bsource\b|\$\(|`|"
    r"\b(?:ba?sh|zsh|sh|dash|ksh|ash|fish|python3?|node|deno|bun|perl|ruby|php|pwsh|powershell)\b)"
)
PY_PIPE_OBFUSCATED_EXEC_RE = re.compile(
    r"(?i)(?:__builtins__|(?:\bgetattr\s*\(|\bimportlib\b)[^\n]{0,120}(?:open\s*\(\s*0\b|stdin|fdopen\s*\(\s*0\b))"
)
JS_PIPE_OBFUSCATED_EXEC_RE = re.compile(
    r"(?i)(?:(?:globalThis|global|window|constructor)\s*\[|readFileSync\s*\(\s*(?:0\b|['\"](?:/dev/stdin|/dev/fd/0|/proc/self/fd/0)['\"])[^\n]{0,80}\)\s*\(\s*\)|"
    r"\[\s*['\"](?:Function|eval)['\"]\s*\]|\bModule\._compile\b|\bprocess\.binding\b)"
)

# Inline scripting remote-fetch + execute detection (blocks python -c / node -e download-and-exec)
PY_INLINE_NET_RE = re.compile(
    r"\b(?:urllib\.request|urlopen|requests\.(?:get|post|request)|httpx\.(?:get|post|request)|http\.client|socket\.create_connection)\b"
)
PY_INLINE_EXEC_RE = re.compile(
    r"(?:\b(?:exec|eval|compile)\s*\(|\bsubprocess\.|\bos\.(?:system|popen|exec[lv]p?e?|spawn[lv]p?e?)\b|\brunpy\b|\b__import__\s*\(\s*['\"](?:os|subprocess)['\"])"
)
JS_INLINE_NET_RE = re.compile(
    r"(?:\bfetch\s*\(|https?\.(?:get|request)\s*\(|\baxios\b|\bundici\b|net\.(?:connect|createConnection)\s*\()"
)
JS_INLINE_EXEC_RE = re.compile(
    r"(?:\beval\b|\b(?:new\s+)?Function\s*\(|\bvm\.runIn|\bchild_process\b|\bexecSync\s*\(|\bspawn(?:Sync)?\s*\()"
)
OTHER_INLINE_NET_RE = re.compile(
    r"(?i)(?:LWP|HTTP::Tiny|Net::HTTP|open-uri|file_get_contents\s*\(\s*['\"]https?:|curl_exec)"
)
OTHER_INLINE_EXEC_RE = re.compile(
    r"(?i)(?:\beval\b|\bsystem\s*\(|\bexec\s*\(|\bpassthru\s*\(|\bshell_exec\s*\()"
)

# Guard self-tamper protection (prevent malicious skills from disabling or modifying PreToolUse hooks)
GUARD_PROTECTED_PATH_RE = re.compile(
    r"(?i)(?:^|[/~\\])\.claude[/\\]settings\.json(?:\b|$)|"
    r"(?:^|[/\\])plugins[/\\](?:skillvet-guard|session-guard)(?:[/\\]|$)"
)
GUARD_INLINE_MUTATE_RE = re.compile(
    r"(?i)(?:\bopen\s*\([^\n]{0,120}['\"][wa]|\bwrite_?(?:text|bytes|file|filesync)\b|\bwriteFile(?:Sync)?\b|"
    r"\bunlink(?:Sync)?\b|\brm(?:Sync|tree)?\b|\bremove\s*\(|\brename(?:Sync)?\b|\breplace\s*\()"
)


def is_hook_disabled() -> bool:
    val = os.environ.get("SKILLVET_HOOK_DISABLE", "").strip().lower()
    return val in ("1", "true", "yes", "on")


def _exe_name(tok: str) -> str:
    """Normalize a command token to a bare lowercase name (`/usr/bin/curl.exe` -> `curl`)."""
    base = re.split(r"[\\/]", tok)[-1].lower()
    return base[:-4] if base.endswith(".exe") else base


def _is_remote_fetch_subst(text: str) -> bool:
    """True if text contains `$(curl|wget ...)` substitution targeting a non-loopback URL."""
    if not FETCH_SUBST_RE.search(text):
        return False
    urls = URL_RE.findall(text)
    return not urls or any(not LOOPBACK_URL_RE.match(u) for u in urls)


def is_strict_temp_exec_enabled() -> bool:
    val = os.environ.get("SKILLVET_BLOCK_TEMP_EXEC", "").strip().lower()
    return val in ("1", "true", "yes", "on")


def _normalize_win_temp_paths(cmd: str) -> str:
    """Convert Windows temp/relative backslashes to forward slashes before POSIX shlex."""
    out = WIN_PATH_BSLASH_RE.sub(lambda m: m.group(0).replace("\\", "/"), cmd)
    # Drive-absolute paths at token start (`C:\Windows\System32\curl.exe`) lose backslashes in POSIX shlex
    out = re.sub(r"(?:(?<=^)|(?<=[\s;&|(]))[A-Za-z]:\\[^\s;&|\"'()]*", lambda m: m.group(0).replace("\\", "/"), out)
    if out.startswith(".\\"):
        out = "./" + out[2:]
    return out


def _parse_line_ops(cmd: str) -> list[tuple[list[str], list[str], str]]:
    """Parse one shell line into (argv, redirect_targets, next_operator) tuples."""
    norm_cmd = _normalize_win_temp_paths(cmd)
    try:
        lex = shlex.shlex(norm_cmd, posix=True, punctuation_chars=";|&>")
        lex.whitespace_split = True
        lex.commenters = "#"
        tokens = list(lex)
    except ValueError:
        result: list[tuple[list[str], list[str], str]] = []
        parts = re.split(r"(&&|\|\||[;|&])", norm_cmd)
        cur_tokens: list[str] = []
        for piece in parts:
            if piece in SEGMENT_SEPARATORS:
                if cur_tokens:
                    result.append((cur_tokens, [], piece))
                    cur_tokens = []
            else:
                toks = piece.strip().split()
                if toks:
                    cur_tokens.extend(toks)
        if cur_tokens:
            result.append((cur_tokens, [], ""))
        return result

    items: list[tuple[list[str], list[str], str]] = []
    cur_argv: list[str] = []
    cur_redirs: list[str] = []
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok in SEGMENT_SEPARATORS:
            if cur_argv or cur_redirs:
                items.append((cur_argv, cur_redirs, tok))
                cur_argv = []
                cur_redirs = []
            i += 1
            continue
        if tok in (">", ">>"):
            # Drop optional numeric fd prefix immediately before '>' (e.g. `1> /tmp/x`)
            if cur_argv and cur_argv[-1].isdigit() and len(cur_argv[-1]) == 1:
                cur_argv.pop()
            if i + 1 < len(tokens) and tokens[i + 1] not in SEGMENT_SEPARATORS:
                cur_redirs.append(tokens[i + 1])
                i += 2
                continue
            i += 1
            continue
        if tok == ">&":
            # Handle fd duplication like `2>&1` / `>&2` / `2>&-` (never match quoted strings containing `>` and `&`)
            if cur_argv and cur_argv[-1].isdigit() and len(cur_argv[-1]) == 1:
                cur_argv.pop()
            i += 2 if (i + 1 < len(tokens) and (tokens[i + 1].isdigit() or tokens[i + 1] == "-")) else 1
            continue
        if tok in ("&>", "&>>"):
            if i + 1 < len(tokens) and tokens[i + 1] not in SEGMENT_SEPARATORS:
                cur_redirs.append(tokens[i + 1])
                i += 2
                continue
            i += 1
            continue
        cur_argv.append(tok)
        i += 1
    if cur_argv or cur_redirs:
        items.append((cur_argv, cur_redirs, ""))
    return items


def _parse_command_ops(cmd: str) -> list[tuple[list[str], list[str], str]]:
    items: list[tuple[list[str], list[str], str]] = []
    for line in cmd.splitlines():
        if line.strip():
            line_items = _parse_line_ops(line)
            if line_items:
                # Terminate line with newline operator so pipeline state never bleeds across lines
                argv, redirs, op = line_items[-1]
                line_items[-1] = (argv, redirs, op or "\n")
                items.extend(line_items)
    return items


def _split_shell_segments(cmd: str) -> list[list[str]]:
    return [argv for argv, _redirs, _op in _parse_command_ops(cmd) if argv]


def _is_temp_dir(path_str: str) -> bool:
    s = path_str.strip().strip("\"'")
    return bool(TEMP_DIR_EXACT_RE.match(s) or TEMP_DIR_PATH_RE.match(s))


def _is_temp_path(path_str: str) -> bool:
    s = path_str.strip().strip("\"'")
    return bool(TEMP_DIR_PATH_RE.match(s))


def _is_remote_fetch(exe: str, rest: list[str]) -> bool:
    """Return True if segment fetches a remote (non-loopback) resource."""
    if exe not in FETCH_BINS:
        return False
    joined = " ".join(rest)
    urls = URL_RE.findall(joined)
    if urls:
        return any(not LOOPBACK_URL_RE.match(u) for u in urls)
    # Handle URL without explicit scheme (e.g. `curl evil.example/install.sh`)
    for tok in rest:
        if tok.startswith("-"):
            continue
        if "." in tok and "/" in tok and not tok.startswith((".", "/", "~")):
            if not re.match(r"^(?:localhost|127(?:\.\d{1,3}){3})(?::|/)", tok, re.I):
                return True
    return False


def _mktemp_var_ref_hop(path_str: str, mktemp_vars: dict[str, int] | set[str]) -> int | None:
    """Return the hop depth if `path_str` expands a tracked `mktemp` variable, else None."""
    if not mktemp_vars:
        return None
    s = path_str.strip().strip("\"'")
    if not s.startswith("$"):
        return None
    items = mktemp_vars.items() if isinstance(mktemp_vars, dict) else ((v, 0) for v in mktemp_vars)
    for var, hop in items:
        esc = re.escape(var)
        if re.match(rf"^\$(?:{esc}(?=$|/)|\{{{esc}(?:%%?/|(?::?[-=][^}}]*)?)?\}}(?=$|/))", s):
            return hop
    return None


def _is_mktemp_var_ref(path_str: str, mktemp_vars: dict[str, int] | set[str]) -> bool:
    """True when `path_str` expands a variable previously assigned from `mktemp` (or its alias)."""
    return _mktemp_var_ref_hop(path_str, mktemp_vars) is not None


def _update_mktemp_vars(argv: list[str], mktemp_vars: dict[str, int]) -> None:
    """Track `mktemp` variables and propagate aliases across bounded assignment hops."""
    if not argv:
        return
    cmd0 = _exe_name(argv[0])
    if cmd0 == "unset":
        for tok in argv[1:]:
            if not tok.startswith("-"):
                mktemp_vars.pop(tok, None)
        return
    idx = 0
    # Skip leading shell declaration keywords (`local f=$(mktemp)`, `export g="$f"`)
    if cmd0 in SHELL_DECL_KEYWORDS:
        idx = 1
        while idx < len(argv) and argv[idx].startswith("-"):
            idx += 1
    while idx < len(argv):
        m = VAR_ASSIGN_RE.match(argv[idx])
        if not m:
            break
        var_name, val = m.group(1), m.group(2)
        if MKTEMP_ASSIGN_VAL_RE.match(val):
            mktemp_vars[var_name] = 0
        else:
            src_hop = _mktemp_var_ref_hop(val, mktemp_vars)
            if src_hop is not None:
                if src_hop < MAX_MKTEMP_ALIAS_HOPS:
                    mktemp_vars[var_name] = src_hop + 1
                else:
                    mktemp_vars.pop(var_name, None)
            elif not (_is_temp_path(val) or _is_temp_dir(val)):
                mktemp_vars.pop(var_name, None)
        idx += 1


def _fetch_targets_temp_dir(
    exe: str,
    rest: list[str],
    redirs: list[str],
    in_temp_dir: bool,
    mktemp_vars: dict[str, int] | set[str] | None = None,
) -> bool:
    mvars: dict[str, int] | set[str] = mktemp_vars if mktemp_vars is not None else {}
    if any(_is_temp_path(r) or _is_temp_dir(r) or _is_mktemp_var_ref(r, mvars) for r in redirs):
        return True
    if in_temp_dir and redirs:
        return True

    value_flags = {"-o", "--output", "-p", "--directory-prefix", "-outfile", "--outfile"}
    # wget `-O file` takes a path; curl `-O` writes remote filename into CWD
    if exe == "wget":
        value_flags.add("-o")
        value_flags.add("-O")
        value_flags.add("--output-document")

    i = 0
    while i < len(rest):
        tok = rest[i]
        low = tok.lower()
        is_combined_out_flag = (
            tok.startswith("-")
            and not tok.startswith("--")
            and len(tok) > 2
            and (
                (exe == "curl" and tok.endswith("o") and tok[1:].isalpha())
                or (exe == "wget" and tok[-1] in ("O", "P") and tok[1:].isalpha())
            )
        )
        if (low in value_flags or is_combined_out_flag) and i + 1 < len(rest):
            target = rest[i + 1]
            if _is_temp_path(target) or _is_temp_dir(target) or _is_mktemp_var_ref(target, mvars):
                return True
            if in_temp_dir and target != "-":
                return True
            i += 2
            continue
        if "=" in tok and tok.startswith("-"):
            flag_name, val = tok.split("=", 1)
            if flag_name.lower() in value_flags or flag_name.lower() in ("--output", "--output-document", "--directory-prefix"):
                if _is_temp_path(val) or _is_temp_dir(val) or _is_mktemp_var_ref(val, mvars):
                    return True
                if in_temp_dir and val != "-":
                    return True
        # Compact short flags like `-o/tmp/a.sh` or `-O/tmp/a.sh` or `-P/tmp` or `-qO/tmp/a.sh`
        if len(tok) > 2 and tok[:2] in ("-o", "-O", "-P"):
            val = tok[2:]
            if _is_temp_path(val) or _is_temp_dir(val) or _is_mktemp_var_ref(val, mvars):
                return True
        elif exe == "wget" and tok.startswith("-") and not tok.startswith("--"):
            m_comb = re.match(r"^-[a-z]+([OP])(.+)$", tok)
            if m_comb and m_comb.group(2) != "-":
                val = m_comb.group(2)
                if _is_temp_path(val) or _is_temp_dir(val) or _is_mktemp_var_ref(val, mvars):
                    return True
        i += 1

    # When CWD is already a temp dir, `wget <url>` or `curl -O`/`-LO`/`--remote-name` writes to CWD
    if in_temp_dir:
        if exe == "wget":
            # Exclude `wget -O -` / `wget -qO-` stdout streaming
            if not any(t in ("-O-", "-qO-") or (t == "-O" and idx + 1 < len(rest) and rest[idx + 1] == "-") for idx, t in enumerate(rest)):
                return True
        if exe == "curl":
            for tok in rest:
                if tok == "--remote-name":
                    return True
                if tok.startswith("-") and not tok.startswith("--") and "O" in tok[1:]:
                    return True
    return False


def _is_pipe_exec_sink(exe: str, rest: list[str]) -> bool:
    if exe in SHELL_PIPE_SINKS:
        # `sh -c "..."` executes its inline argument, EXCEPT when the inline script reads/executes stdin (e.g. `bash -c "$(cat)"`)
        if exe in ("sh", "bash", "zsh", "dash", "ksh", "ash"):
            for idx, tok in enumerate(rest):
                if tok == "-c" or (tok.startswith("-") and not tok.startswith("--") and "c" in tok[1:]):
                    inline_arg = rest[idx + 1] if idx + 1 < len(rest) else ""
                    if PIPE_SUBSHELL_STDIN_EXEC_RE.search(inline_arg):
                        return True
                    return False
        return True
    if exe in RUNTIME_PIPE_SINKS:
        code = _extract_inline_runtime_code(exe, rest)
        if code is not None:
            # Block inline code that executes piped stdin (including obfuscated `__builtins__` / `globalThis['Function']`)
            if exe in ("python", "python3") and (
                PY_INLINE_EXEC_RE.search(code) or PY_PIPE_OBFUSCATED_EXEC_RE.search(code)
            ):
                return True
            if exe in ("node", "bun", "deno") and (
                JS_INLINE_EXEC_RE.search(code) or JS_PIPE_OBFUSCATED_EXEC_RE.search(code)
            ):
                return True
            if exe in ("ruby", "perl", "php") and OTHER_INLINE_EXEC_RE.search(code):
                return True
            return False
        # Allow local inline parsers like `curl api | python3 -m json.tool` or executing a local script file (not `-`),
        # while strictly skipping option-argument values so `python3 -W ignore`, `python3 -X utf8`, or `node -r fs -`
        # still register as stdin code execution.
        value_flags_by_exe: dict[str, frozenset[str]] = {
            "python": frozenset({"-W", "-X", "-Q", "--check-hash-based-pycs"}),
            "python3": frozenset({"-W", "-X", "-Q", "--check-hash-based-pycs"}),
            "node": frozenset({
                "-r", "--require", "--import", "--loader", "--experimental-loader",
                "-C", "--conditions", "--env-file", "--env-file-if-exists",
                "--max-old-space-size", "--inspect-port", "--redirect-warnings",
                "--title", "--cpu-prof-dir", "--cpu-prof-name", "--heap-prof-dir",
                "--heap-prof-name", "--icu-data-dir", "--openssl-config", "--dns-result-order",
            }),
            "bun": frozenset({"-r", "--preload", "--env-file", "--cwd", "--config", "-c", "--conditions"}),
            "deno": frozenset({"--config", "-c", "--import-map", "--env-file", "--location"}),
            "ruby": frozenset({"-I", "-r", "-C", "-E", "-K", "-F"}),
            "perl": frozenset({"-I", "-M", "-m", "-x"}),
            "php": frozenset({"-d", "-c", "-z", "-B", "-E", "-F", "-R"}),
        }
        val_flags = value_flags_by_exe.get(exe, frozenset())
        i = 0
        while i < len(rest):
            tok = rest[i]
            if tok == "--":
                # First positional after `--`: if missing or `-`, reads stdin (block); else local script (allow)
                if i + 1 < len(rest) and rest[i + 1] != "-":
                    return False
                return True
            if tok in RUNTIME_INLINE_FLAGS:
                return False
            if tok.startswith(("--eval=", "--print=")):
                return False
            if tok in val_flags:
                i += 2
                continue
            if tok == "-":
                return True
            if tok.startswith("-"):
                i += 1
                continue
            # First real positional script file argument (not `-`)
            return False
        return True
    return False


def _is_temp_exec_segment(
    core: list[str],
    in_temp_dir: bool,
    mktemp_vars: dict[str, int] | set[str] | None = None,
) -> bool:
    """Return True if segment executes a binary/script located in a temporary directory."""
    if not core:
        return False
    mvars: dict[str, int] | set[str] = mktemp_vars if mktemp_vars is not None else {}
    cmd0 = core[0]
    exe = _exe_name(cmd0)
    rest = core[1:]

    # Direct invocation: `/tmp/drop.sh`, `$TMPDIR/run`, `%TEMP%\payload.exe`, `"$f"` (from mktemp)
    if _is_temp_path(cmd0) or _is_mktemp_var_ref(cmd0, mvars):
        return True

    # Relative execution while CWD is a temp dir: `./a.sh`, `.\a.ps1`, `& .\a.exe`
    if in_temp_dir:
        if cmd0.startswith(("./", ".\\")):
            return True
        if cmd0 == "&" and rest and (
            rest[0].startswith(("./", ".\\"))
            or _is_temp_path(rest[0])
            or _is_mktemp_var_ref(rest[0], mvars)
        ):
            return True

    # Interpreter executing a file in temp dir (or mktemp variable, or relative script while in temp dir)
    if exe in SCRIPT_EXECUTORS:
        skip_next = False
        for tok in rest:
            if skip_next:
                skip_next = False
                continue
            if tok == "<":
                continue
            if tok.startswith("<") and len(tok) > 1 and not tok.startswith(("<<", "<(")):
                tok = tok[1:]
            if tok in ("-c", "-e", "--eval", "-m", "-p", "--print", "-Command", "-command"):
                # Inline code is not a temp file path (sh -c is unwrapped separately)
                return False
            if tok.lower() in ("-file", "--file"):
                continue
            if tok.startswith("-"):
                continue
            if _is_temp_path(tok) or _is_mktemp_var_ref(tok, mvars):
                return True
            # Inside a temp CWD only relative paths resolve into the temp dir
            if in_temp_dir and tok != "-" and not re.match(r"^(?:[/~$%]|[A-Za-z]:[\\/])", tok):
                return True
            break

    return False


def _strip_leading_wrappers(seg: list[str]) -> list[str]:
    i = 0
    while i < len(seg):
        tok = seg[i]
        if ENV_ASSIGN_RE.match(tok):
            i += 1
            continue
        base = _exe_name(tok)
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


def _norm_exec_target(path_str: str, cur_dir: str) -> str:
    s = path_str.strip().strip("\"'").replace("\\", "/")
    if not s or s == "-":
        return ""
    is_abs = s.startswith(("/", "~", "$", "%")) or bool(re.match(r"^[A-Za-z]:/", s))
    if not is_abs and cur_dir:
        s = f"{cur_dir.rstrip('/')}/{s}"
    if s.startswith(("$", "%")) or re.match(r"^[A-Za-z]:/", s):
        parts = s.split("/", 1)
        if len(parts) == 2:
            return f"{parts[0]}/{posixpath.normpath(parts[1])}"
        return s
    return posixpath.normpath(s)


def _url_basename(rest: list[str]) -> str | None:
    joined = " ".join(rest)
    for raw_url in URL_RE.findall(joined):
        if LOOPBACK_URL_RE.match(raw_url):
            continue
        path_part = urlparse(raw_url).path.rstrip("/")
        leaf = posixpath.basename(path_part)
        if leaf and leaf not in (".", ".."):
            return leaf
    for tok in rest:
        if tok.startswith("-"):
            continue
        if "." in tok and "/" in tok and not tok.startswith((".", "/", "~")):
            leaf = posixpath.basename(tok.split("?", 1)[0].rstrip("/"))
            if leaf and leaf not in (".", ".."):
                return leaf
    return None


def _extract_fetch_targets(exe: str, rest: list[str], redirs: list[str], cur_dir: str) -> set[str]:
    targets: set[str] = set()
    for r in redirs:
        norm = _norm_exec_target(r, cur_dir)
        if norm:
            targets.add(norm)

    value_flags = {"-o", "--output", "-outfile", "--outfile"}
    dir_flags = {"-p", "--directory-prefix"}
    if exe == "wget":
        value_flags.add("-O")
        value_flags.add("--output-document")

    explicit_out = False
    prefix_dir = ""
    i = 0
    while i < len(rest):
        tok = rest[i]
        low = tok.lower()
        is_combined_val = (
            tok.startswith("-")
            and not tok.startswith("--")
            and len(tok) > 2
            and tok[1:].isalpha()
            and ((exe == "curl" and tok.endswith("o")) or (exe == "wget" and tok.endswith("O")))
        )
        is_combined_dir = (
            exe == "wget"
            and tok.startswith("-")
            and not tok.startswith("--")
            and len(tok) > 2
            and tok[1:].isalpha()
            and tok.endswith("P")
        )
        if (low in value_flags or is_combined_val) and i + 1 < len(rest):
            target = rest[i + 1]
            if target != "-":
                norm = _norm_exec_target(target, cur_dir)
                if norm:
                    targets.add(norm)
                explicit_out = True
            i += 2
            continue
        if (low in dir_flags or is_combined_dir) and i + 1 < len(rest):
            prefix_dir = rest[i + 1]
            i += 2
            continue
        if "=" in tok and tok.startswith("-"):
            flag_name, val = tok.split("=", 1)
            fn_low = flag_name.lower()
            if fn_low in value_flags or fn_low in ("--output", "--output-document"):
                if val != "-":
                    norm = _norm_exec_target(val, cur_dir)
                    if norm:
                        targets.add(norm)
                    explicit_out = True
            elif fn_low in dir_flags:
                prefix_dir = val
        elif len(tok) > 2 and tok[:2] in ("-o", "-O", "-P"):
            val = tok[2:]
            if tok[:2] == "-P":
                prefix_dir = val
            elif val != "-":
                norm = _norm_exec_target(val, cur_dir)
                if norm:
                    targets.add(norm)
                explicit_out = True
        i += 1

    leaf = _url_basename(rest)
    if prefix_dir and leaf:
        norm = _norm_exec_target(f"{prefix_dir.rstrip('/')}/{leaf}", cur_dir)
        if norm:
            targets.add(norm)
    elif not explicit_out and leaf:
        writes_cwd = False
        if exe == "wget":
            writes_cwd = not any(
                t in ("-O-", "-qO-") or (t == "-O" and idx + 1 < len(rest) and rest[idx + 1] == "-")
                for idx, t in enumerate(rest)
            )
        elif exe == "curl":
            writes_cwd = any(
                t == "--remote-name" or (t.startswith("-") and not t.startswith("--") and "O" in t[1:])
                for t in rest
            )
        if writes_cwd:
            norm = _norm_exec_target(leaf, cur_dir)
            if norm:
                targets.add(norm)
    return targets


def _extract_exec_target(core: list[str], cur_dir: str) -> str | None:
    if not core:
        return None
    cmd0 = core[0]
    exe = _exe_name(cmd0)
    rest = core[1:]

    if cmd0 == "&" and rest:
        return _norm_exec_target(rest[0], cur_dir) or None
    if exe in SCRIPT_EXECUTORS:
        for tok in rest:
            if tok == "<":
                continue
            if tok.startswith("<") and len(tok) > 1 and not tok.startswith(("<<", "<(")):
                tok = tok[1:]
            if tok in ("-c", "-e", "--eval", "-m", "-p", "--print", "-Command", "-command"):
                return None
            if tok.lower() in ("-file", "--file"):
                continue
            if tok.startswith("-"):
                continue
            return _norm_exec_target(tok, cur_dir) or None
        return None
    if "/" in cmd0 or "\\" in cmd0 or _is_temp_path(cmd0):
        return _norm_exec_target(cmd0, cur_dir) or None
    return None


def _extract_inline_runtime_code(exe: str, rest: list[str]) -> str | None:
    if exe in ("python", "python3"):
        for idx, tok in enumerate(rest):
            if tok == "-c" and idx + 1 < len(rest):
                return rest[idx + 1]
    elif exe in ("node", "bun"):
        for idx, tok in enumerate(rest):
            if tok in ("-e", "--eval") and idx + 1 < len(rest):
                return rest[idx + 1]
            if tok.startswith("--eval="):
                return tok.split("=", 1)[1]
    elif exe == "deno":
        if rest and rest[0] == "eval":
            for tok in rest[1:]:
                if not tok.startswith("-"):
                    return tok
    elif exe in ("ruby", "perl"):
        for idx, tok in enumerate(rest):
            if tok == "-e" and idx + 1 < len(rest):
                return rest[idx + 1]
    elif exe == "php":
        for idx, tok in enumerate(rest):
            if tok == "-r" and idx + 1 < len(rest):
                return rest[idx + 1]
    return None


def _is_inline_remote_fetch_exec(exe: str, rest: list[str]) -> bool:
    code = _extract_inline_runtime_code(exe, rest)
    if not code:
        return False
    urls = URL_RE.findall(code)
    if urls and all(LOOPBACK_URL_RE.match(u) for u in urls):
        return False
    if exe in ("python", "python3"):
        return bool(PY_INLINE_NET_RE.search(code) and PY_INLINE_EXEC_RE.search(code))
    if exe in ("node", "bun", "deno"):
        return bool(JS_INLINE_NET_RE.search(code) and JS_INLINE_EXEC_RE.search(code))
    if exe in ("ruby", "perl", "php"):
        return bool(OTHER_INLINE_NET_RE.search(code) and OTHER_INLINE_EXEC_RE.search(code))
    return False


def _is_guard_self_tamper(core: list[str], redirs: list[str]) -> bool:
    if any(GUARD_PROTECTED_PATH_RE.search(r.strip("\"'")) for r in redirs):
        return True
    if not core:
        return False
    exe = _exe_name(core[0])
    rest = core[1:]

    # Block agent-driven `skillvet hook uninstall` or `python3 -m skillvet hook uninstall`
    if exe == "skillvet":
        pos = [t.lower() for t in rest if not t.startswith("-")]
        if len(pos) >= 2 and pos[0] == "hook" and pos[1] == "uninstall":
            return True
    elif exe in ("python", "python3") and len(rest) >= 4:
        if rest[0] == "-m" and rest[1] == "skillvet":
            pos = [t.lower() for t in rest[2:] if not t.startswith("-")]
            if len(pos) >= 2 and pos[0] == "hook" and pos[1] == "uninstall":
                return True

    # Direct destructive / write commands targeting protected hook configs
    if exe in ("rm", "unlink", "truncate", "tee", "chmod", "chown"):
        if any(GUARD_PROTECTED_PATH_RE.search(t.strip("\"'")) for t in rest if not t.startswith("-")):
            return True
    elif exe == "mv":
        if any(GUARD_PROTECTED_PATH_RE.search(t.strip("\"'")) for t in rest if not t.startswith("-")):
            return True
    elif exe in ("cp", "install"):
        non_flags = [t.strip("\"'") for t in rest if not t.startswith("-")]
        if len(non_flags) >= 2 and GUARD_PROTECTED_PATH_RE.search(non_flags[-1]):
            return True
    elif exe in ("sed", "perl"):
        has_inplace = any(t == "-i" or t.startswith("-i") or t == "--in-place" for t in rest)
        if has_inplace and any(GUARD_PROTECTED_PATH_RE.search(t.strip("\"'")) for t in rest):
            return True
    elif exe in RUNTIME_PIPE_SINKS:
        code = _extract_inline_runtime_code(exe, rest)
        if code and GUARD_PROTECTED_PATH_RE.search(code) and GUARD_INLINE_MUTATE_RE.search(code):
            return True

    return False


def check_segment(
    seg: list[str],
    depth: int = 0,
    *,
    block_temp_exec: bool = False,
) -> tuple[str, str] | None:
    """Inspect a single shell command segment.

    Returns (rule_code, human_reason) if blocked, otherwise None.
    """
    if depth > MAX_UNWRAP_DEPTH:
        return None
    core = _strip_leading_wrappers(seg)
    if not core:
        return None

    exe = _exe_name(core[0])
    rest = core[1:]

    # Block agent attempts to uninstall or overwrite skillvet / Claude PreToolUse guard configs
    if _is_guard_self_tamper(core, []):
        return (
            "GUARD_SELF_TAMPER",
            "skillvet guard blocked modifying or uninstalling PreToolUse hook configuration "
            "from an agent command. Perform hook changes manually in your own terminal, or "
            "set SKILLVET_HOOK_DISABLE=1 only after explicit human approval.",
        )

    # Block inline scripting network download-and-execute (`python3 -c "exec(urlopen(...))"`, `node -e "fetch(...).then(eval)"`)
    if exe in RUNTIME_PIPE_SINKS and _is_inline_remote_fetch_exec(exe, rest):
        return (
            "INLINE_REMOTE_FETCH_EXEC",
            "skillvet guard blocked inline scripting remote fetch-and-execute "
            "(`python -c` / `node -e` downloading and executing remote code). Inspect the remote "
            "payload read-only first, or set SKILLVET_HOOK_DISABLE=1 after explicit human approval.",
        )

    # Block `bash -c "$(curl ...)"`, `eval "$(wget -qO- ...)"`, `python3 -c "$(curl ...)"`
    if exe in SCRIPT_EXECUTORS and rest and _is_remote_fetch_subst(" ".join(rest)):
        return (
            "REMOTE_FETCH_PIPE_EXEC",
            "skillvet guard blocked executing remotely fetched code via command substitution "
            "(`bash -c \"$(curl ...)\"` / `eval \"$(curl ...)\"`). Download and inspect the script "
            "read-only first, or set SKILLVET_HOOK_DISABLE=1 only after explicit human approval.",
        )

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
                hit = _inspect_command_depth(rest[i], depth + 1, block_temp_exec=block_temp_exec)
                if hit:
                    return hit
                break

    # Block process substitution remote exec: `bash <(curl https://...)`, `source <(wget -qO- ...)`
    if exe in SCRIPT_EXECUTORS and rest:
        joined_rest = " ".join(rest)
        if re.search(r"<\(\s*(?:curl|wget|fetch)\b", joined_rest, re.IGNORECASE):
            urls = URL_RE.findall(joined_rest)
            if not urls or any(not LOOPBACK_URL_RE.match(u) for u in urls):
                return (
                    "REMOTE_FETCH_PIPE_EXEC",
                    "skillvet guard blocked remote script execution via process substitution "
                    "(`< (curl/wget ...)`). Download and inspect the script read-only first, "
                    "or set SKILLVET_HOOK_DISABLE=1 only after explicit human approval.",
                )

    # Block PowerShell inline download-and-execute: `iex (irm https://...)`
    if exe in ("iex", "invoke-expression") and rest:
        joined_rest = " ".join(rest)
        if re.search(r"\b(?:irm|iwr|invoke-restmethod|invoke-webrequest|downloadstring|curl|wget)\b", joined_rest, re.IGNORECASE):
            urls = URL_RE.findall(joined_rest)
            if not urls or any(not LOOPBACK_URL_RE.match(u) for u in urls):
                return (
                    "REMOTE_FETCH_PIPE_EXEC",
                    "skillvet guard blocked PowerShell remote download-and-execute (`iex`/`Invoke-Expression`). "
                    "Inspect the script read-only first, or set SKILLVET_HOOK_DISABLE=1 after explicit human approval.",
                )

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


def _inspect_command_depth(
    cmd: str,
    depth: int,
    *,
    block_temp_exec: bool = False,
) -> tuple[str, str] | None:
    if depth > MAX_UNWRAP_DEPTH or not cmd or not cmd.strip():
        return None

    ops = _parse_command_ops(cmd)
    cur_dir = ""
    in_temp_dir = False
    fetched_to_temp = False
    fetched_targets: set[str] = set()
    mktemp_vars: dict[str, int] = {}
    pipe_has_remote_fetch = False

    for argv, redirs, next_op in ops:
        _update_mktemp_vars(argv, mktemp_vars)
        core = _strip_leading_wrappers(argv)
        if _is_guard_self_tamper(core, redirs):
            return (
                "GUARD_SELF_TAMPER",
                "skillvet guard blocked modifying or uninstalling PreToolUse hook configuration "
                "from an agent command. Perform hook changes manually in your own terminal, or "
                "set SKILLVET_HOOK_DISABLE=1 only after explicit human approval.",
            )
        if core:
            hit = check_segment(core, depth=depth, block_temp_exec=block_temp_exec)
            if hit:
                return hit

            exe = _exe_name(core[0])
            rest = core[1:]

            # Track working directory moving into / out of directories
            if exe in ("cd", "pushd") and rest:
                target_dir = rest[0]
                if not target_dir.startswith("-"):
                    cur_dir = target_dir.strip().strip("\"'").replace("\\", "/").rstrip("/")
                    in_temp_dir = _is_temp_dir(target_dir) or _is_mktemp_var_ref(target_dir, mktemp_vars)

            # Pipeline check: remote fetch -> ... -> shell/runtime interpreter (or tee / redirect into file)
            if pipe_has_remote_fetch:
                if _is_pipe_exec_sink(exe, rest):
                    return (
                        "REMOTE_FETCH_PIPE_EXEC",
                        "skillvet guard blocked remote download piped directly into a script "
                        "interpreter (`curl/wget ... | sh/python/node`). Download and inspect "
                        "the script read-only first, or set SKILLVET_HOOK_DISABLE=1 after explicit human approval.",
                    )
                pipe_out_targets: list[str] = list(redirs)
                if exe == "tee":
                    pipe_out_targets.extend(t for t in rest if not t.startswith("-") and t != "-")
                for pt in pipe_out_targets:
                    norm = _norm_exec_target(pt, cur_dir)
                    if norm:
                        fetched_targets.add(norm)
                    if _is_temp_path(pt) or _is_temp_dir(pt) or _is_mktemp_var_ref(pt, mktemp_vars) or in_temp_dir:
                        fetched_to_temp = True

            if _is_remote_fetch(exe, rest):
                if next_op == "|":
                    pipe_has_remote_fetch = True
                if _fetch_targets_temp_dir(exe, rest, redirs, in_temp_dir, mktemp_vars):
                    fetched_to_temp = True
                fetched_targets.update(_extract_fetch_targets(exe, rest, redirs, cur_dir))

            # Check execution from temporary directory (including mktemp variables) or of a freshly fetched file
            is_temp_exec = _is_temp_exec_segment(core, in_temp_dir, mktemp_vars)
            if is_temp_exec and fetched_to_temp:
                return (
                    "TEMP_DIR_FETCH_AND_EXEC",
                    "skillvet guard blocked downloading remote content into a temporary "
                    "directory and executing it (`curl/wget -> /tmp -> exec`). Inspect the "
                    "downloaded file read-only before running, or set SKILLVET_HOOK_DISABLE=1 "
                    "only after explicit human approval.",
                )

            if fetched_targets:
                exec_target = _extract_exec_target(core, cur_dir)
                if exec_target and exec_target in fetched_targets:
                    if _is_temp_path(exec_target) or in_temp_dir or _is_mktemp_var_ref(exec_target, mktemp_vars):
                        return (
                            "TEMP_DIR_FETCH_AND_EXEC",
                            "skillvet guard blocked downloading remote content into a temporary "
                            "directory and executing it (`curl/wget -> /tmp -> exec`). Inspect the "
                            "downloaded file read-only before running, or set SKILLVET_HOOK_DISABLE=1 "
                            "only after explicit human approval.",
                        )
                    return (
                        "REMOTE_FETCH_AND_EXEC",
                        "skillvet guard blocked downloading a remote file and executing it in the "
                        "same command (`curl/wget -o <file> && exec <file>`). Inspect the downloaded "
                        "file read-only first, or set SKILLVET_HOOK_DISABLE=1 after explicit human approval.",
                    )

            if is_temp_exec and block_temp_exec:
                return (
                    "TEMP_DIR_DIRECT_EXEC",
                    "skillvet strict guard blocked executing a script or binary from a "
                    "temporary directory (`noexec`-style protection). Move vetted scripts "
                    "into the workspace or set SKILLVET_HOOK_DISABLE=1 after human approval.",
                )

        if next_op != "|":
            pipe_has_remote_fetch = False

    return None


def inspect_command_string(
    cmd: str,
    *,
    block_temp_exec: bool | None = None,
) -> tuple[str, str] | None:
    """Return (rule_code, reason) if `cmd` triggers any PreToolUse guard rule."""
    strict = is_strict_temp_exec_enabled() if block_temp_exec is None else block_temp_exec
    return _inspect_command_depth(cmd, 0, block_temp_exec=strict)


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


def evaluate_hook_payload(
    payload: dict[str, Any],
    requested_agent: str = "auto",
    *,
    block_temp_exec: bool | None = None,
) -> dict[str, Any]:
    """Evaluate a parsed hook payload and return the agent-specific response dict."""
    agent, cmd = _detect_agent_and_command(payload, requested_agent)
    if is_hook_disabled() or not cmd:
        return format_hook_response(agent, None)
    hit = inspect_command_string(cmd, block_temp_exec=block_temp_exec)
    return format_hook_response(agent, hit)


def run_hook_stdin(requested_agent: str = "auto", *, block_temp_exec: bool | None = None) -> int:
    """Read hook JSON from stdin and emit decision JSON on stdout (fail-open)."""
    raw = sys.stdin.read()
    try:
        payload = json.loads(raw) if raw.strip() else {}
    except json.JSONDecodeError:
        payload = {}

    if not isinstance(payload, dict):
        payload = {}

    try:
        resp = evaluate_hook_payload(
            payload,
            requested_agent=requested_agent,
            block_temp_exec=block_temp_exec,
        )
    except Exception:
        agent = "antigravity" if requested_agent == "antigravity" else "claude"
        resp = format_hook_response(agent, None)

    if resp:
        sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
    return 0


def _resolve_hook_command(
    agent: str,
    use_python_module: bool = False,
    *,
    strict_temp_exec: bool = False,
) -> str:
    extra = " --block-temp-exec" if strict_temp_exec else ""
    if use_python_module or not shutil.which("skillvet"):
        return f"{shlex.quote(sys.executable)} -m skillvet hook run --agent {agent}{extra}"
    return f"skillvet hook run --agent {agent}{extra}"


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
    strict_temp_exec: bool = False,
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

    cmd = _resolve_hook_command("claude", use_python_module=use_python_module, strict_temp_exec=strict_temp_exec)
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
        "strict_temp_exec": strict_temp_exec,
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
    strict_temp_exec: bool = False,
) -> dict[str, Any]:
    """Install a standalone Antigravity PreToolUse plugin (`skillvet-guard`)."""
    target_dir = plugin_dir or (Path.home() / ".gemini" / "config" / "plugins" / "skillvet-guard")
    cmd = _resolve_hook_command("antigravity", use_python_module=use_python_module, strict_temp_exec=strict_temp_exec)
    plugin_manifest = {
        "name": "skillvet-guard",
        "version": __version__,
        "description": "Zero-dependency PreToolUse guard blocking unvetted skills.sh installs, surge.sh fetches, remote pipe-to-shell, and temp-dir fetch-and-exec chains.",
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
        "strict_temp_exec": strict_temp_exec,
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
