"""Single authoritative shell command parser, wrapper unwrapper, fetch classifier,
and precompiled `mktemp` variable-tracking helpers shared across skillvet.

Design constraints:
- Pure Python 3.9+ stdlib only (zero third-party dependencies).
- No heavy top-level imports (`shlex`, `urllib`, `ast`, `typing`, `pathlib` are
  never imported at module load time so `hook run` stays fast).
- Zero dynamic `rf'...'` regex compilation inside loops: all `mktemp` tracking
  patterns are static module-level `LazyPattern` instances compiled at most once.
"""

from __future__ import annotations

from collections import namedtuple
import posixpath
import re

from . import LazyPattern
from .net_policy import (
    SCHEMELESS_HOST_RE,
    URL_RE,
    extract_authority_host,
    extract_urls,
    is_loopback_host,
    is_loopback_url,
    is_strict_loopback_target,
    token_is_remote_target,
)

# ---------------------------------------------------------------------------
# Shared Shell / Interpreter / Fetch Constants
# ---------------------------------------------------------------------------

PIPE_OPS = frozenset({"|", "|&"})
CHAIN_BREAKERS = frozenset({"&&", "||", ";", "&", "\n"})
SEGMENT_SEPARATORS = PIPE_OPS | CHAIN_BREAKERS
SHELL_DECL_KEYWORDS = frozenset({"local", "export", "readonly", "declare", "typeset"})

SUBSHELL_BINS = frozenset({
    "sh", "bash", "zsh", "dash", "ksh", "ash", "fish",
    "pwsh", "powershell", "powershell.exe",
})
SHELL_PIPE_SINKS = frozenset({
    "sh", "bash", "zsh", "dash", "ksh", "ash", "fish",
    "pwsh", "powershell", "powershell.exe", "iex", "invoke-expression",
})
RUNTIME_PIPE_SINKS = frozenset({
    "python", "python3", "node", "deno", "bun", "perl", "ruby", "php", "osascript",
})
SCRIPT_EXECUTORS = SHELL_PIPE_SINKS | RUNTIME_PIPE_SINKS | frozenset({"source", ".", "exec", "eval"})
FETCH_BINS = frozenset({
    "curl", "wget", "iwr", "irm", "invoke-webrequest", "invoke-restmethod", "fetch",
})
NET_STREAM_BINS = frozenset({"nc", "ncat", "socat", "openssl"})
AWK_BINS = frozenset({"awk", "gawk", "mawk", "nawk"})
FILE_READER_BINS = frozenset({"cat", "head", "tail", "tac", "dd", "base64", "gbase64"})
TAR_BINS = frozenset({"tar", "gtar", "bsdtar"})

MAX_UNWRAP_DEPTH = 16
MAX_MKTEMP_ALIAS_HOPS = 5

ENV_ASSIGN_RE = LazyPattern(r"^[A-Za-z_][A-Za-z0-9_]*=.*$", re.DOTALL)
VAR_ASSIGN_RE = LazyPattern(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$", re.DOTALL)
MKTEMP_ASSIGN_VAL_RE = LazyPattern(
    r"^(?:\$\(|`)\s*(?:(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+|(?:command|env|sudo|nice)\s+(?:-\S+\s+)*))*"
    r"(?:(?:\S*[\\/])?mktemp)\b",
    re.IGNORECASE,
)

TEMP_DIR_EXACT_RE = LazyPattern(
    r"^(?:/tmp|/var/tmp|/private/tmp|/dev/shm|"
    r"/(?:private/)?var/folders/[A-Za-z0-9_+-]+/[A-Za-z0-9_+-]+(?:/T)?|"
    r"\$TMPDIR|\$TMP|\$\{(?:TMPDIR|TMP)(?:%%?/|(?::?[-=][^}]*))?\}|"
    r"%TEMP%|%TMP%|\$\{?env:(?:TEMP|TMP)\}?|"
    r"[A-Za-z]:[\\/]Windows[\\/]Temp|"
    r"[A-Za-z]:[\\/]Users[\\/][^\\/]+[\\/]AppData[\\/]Local[\\/]Temp)[\\/]?$",
    re.IGNORECASE,
)
TEMP_DIR_PATH_RE = LazyPattern(
    r"^(?:/tmp/|/var/tmp/|/private/tmp/|/dev/shm/|"
    r"/(?:private/)?var/folders/|"
    r"\$TMPDIR/|\$TMP/|\$\{(?:TMPDIR|TMP)(?:%%?/|(?::?[-=][^}]*))?\}(?:/|[^\s/]+)|"
    r"%TEMP%[\\/]|%TMP%[\\/]|\$\{?env:(?:TEMP|TMP)\}?[\\/]|"
    r"[A-Za-z]:[\\/]Windows[\\/]Temp[\\/]|"
    r"[A-Za-z]:[\\/]Users[\\/][^\\/]+[\\/]AppData[\\/]Local[\\/]Temp[\\/])",
    re.IGNORECASE,
)

_LEADING_VAR_REF_RE = LazyPattern(
    r"^\$(?:([A-Za-z_][A-Za-z0-9_]*)(?=$|/)|\{([A-Za-z_][A-Za-z0-9_]*)(?:%%?/|(?::?[-=][^}]*)?)?\}(?=$|/))"
)
_WIN_TOKEN_PREFIX_RE = LazyPattern(
    r"^(?:(?:[^=]*=|-o|-O|-P))?(?:[A-Za-z]:|%TEMP%|%TMP%|\$\{?env:(?:TEMP|TMP)\}?|\.\.?)(?:\\.*)?$",
    re.IGNORECASE,
)
_WIN_DRIVE_PREFIX_RE = LazyPattern(r"^[A-Za-z]:/")
_SHELL_SPECIAL_ESCAPE_CHARS = frozenset("\"'\\ \t\r\n;|&<>()$`#")

# Fast C-level tokenizer scanning regexes (compiled eagerly once; tiny & always used)
_PAREN_STOP_RE = re.compile(r'[\'"\\()`$]')
_DQUOTE_STOP_RE = re.compile(r'["\\$`]')
_PLAIN_WORD_RE = re.compile(r'[^ \t\r\n;|&<>()"\'\\$`#]+')
_EXPR_STOP_RE = re.compile(r'[\'"\\()$`]')

_VERSIONED_INTERP_RULES: tuple[tuple[LazyPattern, str], ...] = (
    (LazyPattern(r"^python3(?:\.\d+)+$"), "python3"),
    (LazyPattern(r"^python2(?:\.\d+)*$"), "python"),
    (LazyPattern(r"^ruby\d+(?:\.\d+)*$"), "ruby"),
    (LazyPattern(r"^perl\d+(?:\.\d+)*$"), "perl"),
    (LazyPattern(r"^php\d+(?:\.\d+)*$"), "php"),
    (LazyPattern(r"^bash\d+(?:\.\d+)*$"), "bash"),
    (LazyPattern(r"^zsh\d+(?:\.\d+)*$"), "zsh"),
    (LazyPattern(r"^nodejs$"), "node"),
)

# Unified curl / wget / PowerShell / BSD fetch value-option tables
CURL_VAL_FLAGS = frozenset({
    "-o", "--output", "-H", "--header", "-d", "--data", "--data-raw", "--data-binary",
    "--data-urlencode", "-A", "--user-agent", "-e", "--referer", "-u", "--user",
    "-b", "--cookie", "-c", "--cookie-jar", "-K", "--config", "-w", "--write-out",
    "-X", "--request", "--resolve", "--connect-to", "--connect-timeout",
    "-m", "--max-time", "-F", "--form", "-T", "--upload-file", "--output-dir",
    "--cacert", "--cert", "-E", "--key", "-x", "--proxy", "--interface",
    "--max-redirs", "--retry", "--retry-delay", "-r", "--range", "-D", "--dump-header",
    "--unix-socket", "--proto", "--url",
})
CURL_SHORT_VAL_CHARS = frozenset("oHAduebcxmwFTXKrDE")
CURL_BOOL_SHORT_FLAGS = frozenset("fsSLkiIvg46GJORNqanBZv0123")

WGET_VAL_FLAGS = frozenset({
    "-o", "-O", "--output-document", "-P", "--directory-prefix", "-a", "--append-output",
    "-i", "--input-file", "-U", "--user-agent", "--header", "--referer",
    "--post-data", "--post-file", "-T", "--timeout", "-t", "--tries", "-w", "--wait",
    "-Q", "--quota", "-e", "--execute", "-A", "--accept", "-R", "--reject",
    "-D", "--domains", "-I", "--include-directories", "-X", "--exclude-directories",
    "-B", "--base", "-l", "--level", "--ca-certificate", "--certificate",
    "--private-key", "--user", "--password", "--http-user", "--http-password",
    "--load-cookies", "--save-cookies",
})
WGET_BOOL_SHORT_FLAGS = frozenset("qnvNcS46rkpEmLdhV")

PWSH_FETCH_VAL_FLAGS = frozenset({
    "-headers", "-outfile", "-useragent", "-method", "-body", "-contenttype",
    "-proxy", "-proxycredential", "-credential", "-websession", "-sessionvariable",
    "-certificate", "-certificatethumbprint", "-timeoutsec", "-maximumredirection",
    "-infile", "-form", "-token", "-authentication",
})

_SOCAT_NET_ADDR_RE = LazyPattern(
    r"(?i)(?:^|,|\s)(?:TCP[46]?(?:-CONNECT)?|UDP[46]?(?:-CONNECT)?|OPENSSL|SSL|SCTP[46]?):([^:,\s/]+)"
)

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
    "arch": frozenset({"-d", "-e"}),
    "caffeinate": frozenset({"-t", "-w"}),
}
_COMPOUND_PREFIX_WORDS = frozenset({"!", "then", "do", "else", "elif", "if", "while", "until", "coproc"})
_CMD_POS_PREFIX_WORDS = _COMPOUND_PREFIX_WORDS | frozenset({"time"})
_FUNC_NAME_PAREN_RE = LazyPattern(r"^[A-Za-z_][A-Za-z0-9_.-]*\(\)$")
_FUNC_NAME_RE = LazyPattern(r"^[A-Za-z_][A-Za-z0-9_.-]*$")

_XARGS_VAL_FLAGS = frozenset({
    "-I", "-J", "-L", "-n", "-P", "-R", "-S", "-s", "-d", "-E", "-e", "-a",
    "--arg-file", "--delimiter", "--eof", "--max-args", "--max-chars",
    "--max-lines", "--max-procs", "--replace", "--process-slot-var",
})

# Interpreter option value tables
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


# ---------------------------------------------------------------------------
# Core Data Structures (lightweight namedtuples — zero typing/dataclass cost)
# ---------------------------------------------------------------------------

CommandIR = namedtuple(
    "CommandIR",
    [
        "argv",
        "out_redirs",
        "in_redirs",
        "heredocs",
        "subst_cmds",
        "next_op",
        "subshell_opens",
        "subshell_closes",
        "group_opens",
        "group_closes",
    ],
    defaults=(0, 0, 0, 0),
)
_ParsedOp = CommandIR

InterpreterInvocation = namedtuple(
    "InterpreterInvocation",
    [
        "mode",
        "inline_code",
        "module_name",
        "script_file",
        "remaining_args",
        "reads_stdin_flag",
    ],
    defaults=(None, None, None, (), False),
)
_InterpParse = InterpreterInvocation

MktempVarOps = namedtuple(
    "MktempVarOps",
    [
        "fetched",
        "decoded",
        "written",
        "chmodded",
        "cd_into",
        "exec_interp",
        "pipe_exec",
        "cmdsub_exec",
        "direct_run",
    ],
    defaults=(False, False, False, False, False, False, False, False, False),
)


# ---------------------------------------------------------------------------
# Executable Name Normalization
# ---------------------------------------------------------------------------

_EXE_NAME_CACHE: dict[str, str] = {}


def _is_dotted_ascii_digits(s: str) -> bool:
    """Return True iff `s` matches `^[0-9]+(?:\\.[0-9]+)*$`."""
    if not s:
        return False
    prev_dot = True
    for ch in s:
        if ch == ".":
            if prev_dot:
                return False
            prev_dot = True
        elif "0" <= ch <= "9":
            prev_dot = False
        else:
            return False
    return not prev_dot


def exe_name(tok: str) -> str:
    """Normalize a command token to a bare lowercase canonical name.

    Handles paths (`/usr/bin/python3.14` -> `python3`), Windows `.exe` suffix,
    and versioned interpreter binaries (`python3.12`, `ruby3.3`, `perl5.38`,
    `php8.3`, `bash5`, `zsh5.9`, `nodejs`).
    """
    cached = _EXE_NAME_CACHE.get(tok)
    if cached is not None:
        return cached
    s = tok
    if "/" in s:
        s = s.rsplit("/", 1)[-1]
    if "\\" in s:
        s = s.rsplit("\\", 1)[-1]
    base = s.lower()
    if base.endswith(".exe"):
        base = base[:-4]
    res = base
    if base == "nodejs":
        res = "node"
    elif base and base.isascii():
        last = base[-1]
        if "0" <= last <= "9":
            c0 = base[0]
            if c0 == "p":
                if base.startswith("python3.") and _is_dotted_ascii_digits(base[8:]):
                    res = "python3"
                elif base == "python2" or (base.startswith("python2.") and _is_dotted_ascii_digits(base[8:])):
                    res = "python"
                elif base.startswith("perl") and _is_dotted_ascii_digits(base[4:]):
                    res = "perl"
                elif base.startswith("php") and _is_dotted_ascii_digits(base[3:]):
                    res = "php"
            elif c0 == "r":
                if base.startswith("ruby") and _is_dotted_ascii_digits(base[4:]):
                    res = "ruby"
            elif c0 == "b":
                if base.startswith("bash") and _is_dotted_ascii_digits(base[4:]):
                    res = "bash"
            elif c0 == "z":
                if base.startswith("zsh") and _is_dotted_ascii_digits(base[3:]):
                    res = "zsh"
    elif base:
        for pat, canonical in _VERSIONED_INTERP_RULES:
            if pat.match(base):
                res = canonical
                break
    if len(_EXE_NAME_CACHE) < 4096:
        _EXE_NAME_CACHE[tok] = res
    return res


_exe_name = exe_name


# ---------------------------------------------------------------------------
# Single-Pass State-Aware POSIX/Bash/Zsh Tokenizer -> list[CommandIR]
# ---------------------------------------------------------------------------

def decode_ansi_c_quote(s: str, quote_idx: int) -> tuple[str, int]:
    """Decode POSIX/bash/zsh ANSI-C `$'...'` starting at opening `'` (`s[quote_idx]`)."""
    n = len(s)
    i = quote_idx + 1
    out: list[str] = []
    simple_escapes = {
        "a": "\a",
        "b": "\b",
        "e": "\x1b",
        "E": "\x1b",
        "f": "\f",
        "n": "\n",
        "r": "\r",
        "t": "\t",
        "v": "\v",
        "'": "'",
        '"': '"',
        "\\": "\\",
        "?": "?",
    }
    hex_chars = "0123456789abcdefABCDEF"
    oct_chars = "01234567"
    while i < n and s[i] != "'":
        if s[i] != "\\" or i + 1 >= n:
            out.append(s[i])
            i += 1
            continue
        esc = s[i + 1]
        if esc in simple_escapes:
            out.append(simple_escapes[esc])
            i += 2
        elif esc == "x":
            j = i + 2
            while j < n and j < i + 4 and s[j] in hex_chars:
                j += 1
            if j > i + 2:
                out.append(chr(int(s[i + 2 : j], 16)))
                i = j
            else:
                out.append("\\x")
                i += 2
        elif esc in ("u", "U"):
            max_len = 4 if esc == "u" else 8
            j = i + 2
            while j < n and j < i + 2 + max_len and s[j] in hex_chars:
                j += 1
            if j > i + 2:
                cp = int(s[i + 2 : j], 16)
                if 0 <= cp <= 0x10FFFF:
                    out.append(chr(cp))
                else:
                    out.append(s[i:j])
                i = j
            else:
                out.append("\\" + esc)
                i += 2
        elif esc in oct_chars:
            if esc == "0" and i + 4 < n and all(c in oct_chars for c in s[i + 2 : i + 5]):
                val3 = int(s[i + 2 : i + 5], 8)
                if val3 <= 0xFF:
                    out.append(chr(val3))
                    i += 5
                    continue
            j = i + 1
            while j < n and j < i + 4 and s[j] in oct_chars:
                j += 1
            out.append(chr(int(s[i + 1 : j], 8) & 0xFF))
            i = j
        elif esc == "c" and i + 2 < n:
            out.append(chr(ord(s[i + 2].upper()) & 0x1F))
            i += 3
        else:
            out.append("\\")
            out.append(esc)
            i += 2
    if i < n and s[i] == "'":
        i += 1
    return "".join(out), i


def read_balanced_paren(s: str, open_idx: int) -> tuple[str, int]:
    """Iteratively read from `s[open_idx] == '('` until matching `')'`, respecting shell quotes & nesting."""
    n = len(s)
    i = open_idx + 1
    stack: list[str] = ["paren"]
    while i < n and stack:
        mode = stack[-1]
        if mode == "paren":
            m = _PAREN_STOP_RE.search(s, i)
            if not m:
                i = n
                break
            i = m.start()
            ch = m.group(0)
            if ch == "'":
                end = s.find("'", i + 1)
                i = n if end == -1 else end + 1
            elif ch == '"':
                stack.append("dquote")
                i += 1
            elif ch == "\\":
                i = min(i + 2, n)
            elif ch == "(":
                stack.append("paren")
                i += 1
            elif ch == ")":
                stack.pop()
                i += 1
            elif ch == "`":
                i += 1
                while i < n and s[i] != "`":
                    i += 2 if s[i] == "\\" else 1
                if i < n:
                    i += 1
            elif ch == "$":
                if i + 1 < n and s[i + 1] == "'":
                    i += 2
                    while i < n:
                        if s[i] == "\\":
                            i += 2
                        elif s[i] == "'":
                            i += 1
                            break
                        else:
                            i += 1
                else:
                    i += 1
        else:
            m = _DQUOTE_STOP_RE.search(s, i)
            if not m:
                i = n
                break
            i = m.start()
            c2 = m.group(0)
            if c2 == '"':
                stack.pop()
                i += 1
            elif c2 == "\\":
                i = min(i + 2, n)
            elif c2 == "$" and i + 1 < n and s[i + 1] == "(":
                stack.append("paren")
                i += 2
            elif c2 == "`":
                i += 1
                while i < n and s[i] != "`":
                    i += 2 if s[i] == "\\" else 1
                if i < n:
                    i += 1
            else:
                i += 1
    inner_end = i - 1 if not stack else n
    return s[open_idx + 1 : inner_end], i


def read_backtick(s: str, open_idx: int) -> tuple[str, int]:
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


def extract_subst_cmds_from_expr(expr: str) -> list[str]:
    """Linear O(N) stack scan extracting nested `$(...)` and backtick command substitutions."""
    out: list[str] = []
    n = len(expr)
    i = 0
    stack: list[list[Any]] = []
    cmd_subst_depth = 0

    while i < n:
        in_dquote = bool(stack and stack[-1][0] == "dquote")
        m = _DQUOTE_STOP_RE.search(expr, i) if in_dquote else _EXPR_STOP_RE.search(expr, i)
        if not m:
            break
        i = m.start()
        ch = m.group(0)

        if in_dquote:
            if ch == '"':
                stack.pop()
                i += 1
            elif ch == "\\":
                i = min(i + 2, n)
            elif ch == "$" and i + 1 < n and expr[i + 1] == "(":
                if i + 2 < n and expr[i + 2] == "(":
                    stack.append(["arith_outer", i + 1, None])
                    stack.append(["arith_inner", i + 2])
                    i += 3
                else:
                    stack.append(["cmd_subst", i + 1])
                    cmd_subst_depth += 1
                    i += 2
            elif ch == "`":
                inner, next_i = read_backtick(expr, i)
                if cmd_subst_depth == 0 and inner.strip():
                    out.append(inner)
                i = next_i
            else:
                i += 1
            continue

        if ch == "'":
            end = expr.find("'", i + 1)
            i = n if end == -1 else end + 1
        elif ch == '"':
            stack.append(["dquote"])
            i += 1
        elif ch == "\\":
            i = min(i + 2, n)
        elif ch == "$":
            if i + 1 < n and expr[i + 1] == "'":
                _, i = decode_ansi_c_quote(expr, i + 1)
            elif i + 1 < n and expr[i + 1] == "(":
                if i + 2 < n and expr[i + 2] == "(":
                    stack.append(["arith_outer", i + 1, None])
                    stack.append(["arith_inner", i + 2])
                    i += 3
                else:
                    stack.append(["cmd_subst", i + 1])
                    cmd_subst_depth += 1
                    i += 2
            else:
                i += 1
        elif ch == "`":
            inner, next_i = read_backtick(expr, i)
            if cmd_subst_depth == 0 and inner.strip():
                out.append(inner)
            i = next_i
        elif ch == "(":
            stack.append(["paren"])
            i += 1
        elif ch == ")":
            if stack:
                top = stack.pop()
                kind = top[0]
                if kind == "arith_inner":
                    if stack and stack[-1][0] == "arith_outer":
                        stack[-1][2] = i
                elif kind == "arith_outer":
                    outer_open = top[1]
                    inner_close = top[2]
                    if not (inner_close is not None and inner_close == i - 1):
                        if cmd_subst_depth == 0:
                            cand = expr[outer_open + 1 : i]
                            if cand.strip():
                                out.append(cand)
                elif kind == "cmd_subst":
                    cmd_subst_depth = max(0, cmd_subst_depth - 1)
                    if cmd_subst_depth == 0:
                        cand = expr[top[1] + 1 : i]
                        if cand.strip():
                            out.append(cand)
            i += 1
        else:
            i += 1

    for frame in stack:
        if frame[0] == "cmd_subst":
            cand = expr[frame[1] + 1 :]
            if cand.strip():
                out.append(cand)
            break
    return out


def parse_command_ops(cmd: str) -> list[CommandIR]:
    """Single-pass state-aware POSIX/bash/zsh shell tokenizer returning `list[CommandIR]`.

    - Preserves multiline single/double-quoted strings as single arguments.
    - Decodes ANSI-C `$'...'` quotes (including POSIX `\\ooo` and zsh `\\0ooo`).
    - Merges `\\\\\\n` line continuations outside single quotes.
    - Skips heredoc data bodies and attaches them to the declaring command.
    - Keeps balanced `$(...)`, `` `...` ``, `<(...)`, `>(...)` intact and extracts
      active command substitutions for recursive inspection.
    - Recognizes `|&`, `>|`, `>&`, `<`, `0<`, `<<<`, `&>`, `&>>`, `(...)`, `{ ...; }`.
    """
    s = cmd
    n = len(s)
    i = 0

    ops: list[CommandIR] = []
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
    pending_heredocs: list[tuple[list[str], str, bool]] = []
    group_stack: list[tuple[str, int]] = []
    just_closed_group: tuple[str, int] | None = None

    def _is_prefix_only_argv() -> bool:
        if not cur_argv:
            return True
        idx = 0
        m = len(cur_argv)
        in_case_ctx = any(k == "case" for k, _ in group_stack)
        while idx < m:
            t = cur_argv[idx]
            if t in _COMPOUND_PREFIX_WORDS:
                idx += 1
                continue
            if t == "time":
                idx += 1
                while idx < m and cur_argv[idx] in ("-p", "--"):
                    is_dd = cur_argv[idx] == "--"
                    idx += 1
                    if is_dd:
                        break
                continue
            if t == "function" and idx + 1 < m:
                idx += 2
                if idx < m and cur_argv[idx] == "()":
                    idx += 1
                continue
            if _FUNC_NAME_PAREN_RE.match(t):
                idx += 1
                continue
            if idx + 1 < m and cur_argv[idx + 1] == "()" and _FUNC_NAME_RE.match(t):
                idx += 2
                continue
            if t == "case":
                j = idx + 2
                if j < m and cur_argv[j] == "in":
                    j += 1
                while j < m and not cur_argv[j].endswith(")"):
                    j += 1
                if j < m and cur_argv[j].endswith(")"):
                    idx = j + 1
                    continue
                return False
            if in_case_ctx and t.endswith(")") and not t.startswith("((") and not t.endswith("()"):
                idx += 1
                continue
            return False
        return True

    def _in_cmd_pos() -> bool:
        return (
            not word_started
            and _is_prefix_only_argv()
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

        if not was_quoted and tok == "{" and _is_prefix_only_argv() and not cur_out_redirs and not cur_in_redirs:
            cur_argv.clear()
            group_stack.append(("{", len(ops)))
            cur_grp_opens += 1
            just_closed_group = None
            return

        if (
            not was_quoted
            and not cur_argv
            and not cur_out_redirs
            and not cur_in_redirs
            and group_stack
        ):
            top_kind = group_stack[-1][0]
            if (
                (tok == "}" and top_kind == "{")
                or (tok == "fi" and top_kind == "if")
                or (tok == "done" and top_kind == "loop")
                or (tok == "esac" and top_kind == "case")
            ):
                _, start_idx = group_stack.pop()
                if ops:
                    last = ops[-1]
                    ops[-1] = last._replace(group_closes=last.group_closes + 1)
                just_closed_group = (top_kind, start_idx)
                return

        if not was_quoted and _is_prefix_only_argv() and not cur_out_redirs and not cur_in_redirs:
            if tok == "if":
                group_stack.append(("if", len(ops)))
                cur_grp_opens += 1
            elif tok in ("for", "select", "while", "until"):
                group_stack.append(("loop", len(ops)))
                cur_grp_opens += 1
            elif tok == "case":
                group_stack.append(("case", len(ops)))
                cur_grp_opens += 1

        just_closed_group = None
        cur_argv.append(tok)

    def _finish_op(next_op: str) -> None:
        nonlocal cur_argv, cur_out_redirs, cur_in_redirs, cur_heredocs, cur_subst_cmds
        nonlocal cur_sub_opens, cur_grp_opens, pending_redir, just_closed_group
        _flush_word()
        pending_redir = None
        if cur_argv or cur_out_redirs or cur_in_redirs or cur_heredocs or cur_subst_cmds:
            ops.append(
                CommandIR(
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

        if ch in (" ", "\t", "\r"):
            _flush_word()
            i += 1
            continue

        if ch == "\n":
            _finish_op("\n")
            i += 1
            i = _consume_heredocs(i)
            continue

        if ch == "#" and not word_started:
            nl = s.find("\n", i)
            i = n if nl == -1 else nl
            continue

        if ch == "\\":
            if i + 1 < n and s[i + 1] == "\n":
                i += 2
                continue
            if i + 2 < n and s[i + 1] == "\r" and s[i + 2] == "\n":
                i += 3
                continue
            word_started = True
            if i + 1 < n:
                nxt = s[i + 1]
                if (
                    nxt not in _SHELL_SPECIAL_ESCAPE_CHARS
                    and not word_was_quoted
                    and word_buf
                    and _WIN_TOKEN_PREFIX_RE.match("".join(word_buf))
                ):
                    word_buf.append("\\")
                word_buf.append(nxt)
                i += 2
            else:
                i += 1
            continue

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
                        outer_inner, outer_next = read_balanced_paren(s, i + 1)
                        word_buf.append(f"$({outer_inner})")
                        if i + 2 < n and s[i + 2] == "(":
                            arith_inner, inner_next = read_balanced_paren(s, i + 2)
                            if inner_next == outer_next - 1 and outer_next > i + 3 and s[outer_next - 1] == ")":
                                cur_subst_cmds.extend(extract_subst_cmds_from_expr(arith_inner))
                            elif outer_inner.strip():
                                cur_subst_cmds.append(outer_inner)
                        elif outer_inner.strip():
                            cur_subst_cmds.append(outer_inner)
                        i = outer_next
                    else:
                        word_buf.append("$")
                        i += 1
                elif c2 == "`":
                    inner, next_i = read_backtick(s, i)
                    word_buf.append(f"`{inner}`")
                    if inner.strip():
                        cur_subst_cmds.append(inner)
                    i = next_i
            continue

        if ch == "$":
            word_started = True
            if i + 1 < n and s[i + 1] == "'":
                word_was_quoted = True
                decoded, next_i = decode_ansi_c_quote(s, i + 1)
                word_buf.append(decoded)
                i = next_i
                continue
            if i + 1 < n and s[i + 1] == "(":
                outer_inner, outer_next = read_balanced_paren(s, i + 1)
                word_buf.append(f"$({outer_inner})")
                if i + 2 < n and s[i + 2] == "(":
                    arith_inner, inner_next = read_balanced_paren(s, i + 2)
                    if inner_next == outer_next - 1 and outer_next > i + 3 and s[outer_next - 1] == ")":
                        cur_subst_cmds.extend(extract_subst_cmds_from_expr(arith_inner))
                    elif outer_inner.strip():
                        cur_subst_cmds.append(outer_inner)
                elif outer_inner.strip():
                    cur_subst_cmds.append(outer_inner)
                i = outer_next
                continue
            word_buf.append("$")
            i += 1
            continue

        if ch == "`":
            word_started = True
            inner, next_i = read_backtick(s, i)
            word_buf.append(f"`{inner}`")
            if inner.strip():
                cur_subst_cmds.append(inner)
            i = next_i
            continue

        if ch == "(" and i + 1 < n and s[i + 1] == ")" and not cur_out_redirs and not cur_in_redirs:
            if word_started and not word_was_quoted and not cur_argv and _FUNC_NAME_RE.match("".join(word_buf)):
                word_buf.append("()")
                i += 2
                _flush_word()
                continue
            if (
                not word_started
                and (
                    (len(cur_argv) == 1 and _FUNC_NAME_RE.match(cur_argv[0]))
                    or (len(cur_argv) == 2 and cur_argv[0] == "function" and _FUNC_NAME_RE.match(cur_argv[1]))
                )
            ):
                cur_argv.append("()")
                i += 2
                continue

        if ch == "(" and _in_cmd_pos():
            if i + 1 < n and s[i + 1] == "(":
                outer_inner, outer_next = read_balanced_paren(s, i)
                arith_inner, inner_next = read_balanced_paren(s, i + 1)
                if inner_next == outer_next - 1 and outer_next > i + 2 and s[outer_next - 1] == ")":
                    cur_argv.append(f"({outer_inner})")
                    cur_subst_cmds.extend(extract_subst_cmds_from_expr(arith_inner))
                    i = outer_next
                    continue
            cur_argv.clear()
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

        if ch == "<":
            if i + 1 < n and s[i + 1] == "(":
                word_started = True
                inner, next_i = read_balanced_paren(s, i + 1)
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
                inner, next_i = read_balanced_paren(s, i + 1)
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


_parse_command_ops = parse_command_ops


def split_shell_segments(cmd: str) -> list[list[str]]:
    """Tokenize `cmd` into a list of non-empty argv lists."""
    return [op.argv for op in parse_command_ops(cmd) if op.argv]


def procsub_inner(tok: str, kind: str) -> str | None:
    """If `tok` is `<(...)` (kind='<') or `>(...)` (kind='>'), return inner command text."""
    prefix = f"{kind}("
    if tok.startswith(prefix) and tok.endswith(")") and len(tok) > 3:
        return tok[2:-1]
    return None


# ---------------------------------------------------------------------------
# Text-Level Shell Chain & Pipe Splitters (scanner + host_audit compatible)
# ---------------------------------------------------------------------------

def _scan_ansi_c_end(s: str, start_idx: int) -> int:
    """Return index immediately past closing `'` of `$'...'` starting at `$` (`start_idx`)."""
    n = len(s)
    i = start_idx + 2
    while i < n:
        if s[i] == "\\":
            i += 2
        elif s[i] == "'":
            return i + 1
        else:
            i += 1
    return n


def _scan_backtick_end(s: str, start_idx: int) -> int:
    """Return index immediately past closing unescaped backtick starting at `` ` ``."""
    n = len(s)
    i = start_idx + 1
    while i < n:
        if s[i] == "\\":
            i += 2
        elif s[i] == "`":
            return i + 1
        else:
            i += 1
    return n


def split_shell_chain_segments(
    cmd: str,
    *,
    split_newlines: bool = False,
    split_background: bool = False,
    strip_comments: bool = True,
    track_all_parens: bool = False,
) -> list[str]:
    """Split a shell command on top-level `;`, `&&`, `||` (and optionally `\\n` / `&`)
    outside quotes, ANSI-C `$'...'`, backticks, and subshells, while preserving `|`.

    Default flags match `scanner._split_shell_chain_segments`; setting
    `split_newlines=True, split_background=True, strip_comments=False, track_all_parens=True`
    matches `host_audit._split_top_level_clauses`.
    """
    if not cmd:
        return []
    if (
        ";" not in cmd
        and "&&" not in cmd
        and "||" not in cmd
        and (not strip_comments or "#" not in cmd)
        and (not split_newlines or "\n" not in cmd)
        and (not split_background or "&" not in cmd)
    ):
        s = cmd.strip()
        return [s] if s else []

    segs: list[str] = []
    buf: list[str] = []
    in_sq = False
    in_dq = False
    paren_depth = 0
    i = 0
    n = len(cmd)
    while i < n:
        ch = cmd[i]
        if ch == "\\" and not in_sq and i + 1 < n:
            buf.append(ch)
            buf.append(cmd[i + 1])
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
            if ch == "$" and i + 1 < n and cmd[i + 1] == "'":
                end = _scan_ansi_c_end(cmd, i)
                buf.append(cmd[i:end])
                i = end
                continue
            if ch == "`":
                end = _scan_backtick_end(cmd, i)
                buf.append(cmd[i:end])
                i = end
                continue
            if ch == "$" and i + 1 < n and cmd[i + 1] == "(":
                paren_depth += 1
                buf.append("$(")
                i += 2
                continue
            if ch == "(" and (track_all_parens or paren_depth > 0):
                paren_depth += 1
            elif ch == ")" and paren_depth > 0:
                paren_depth -= 1
            if paren_depth == 0:
                if strip_comments and ch == "#" and (i == 0 or cmd[i - 1].isspace()):
                    break
                if ch == ";" or (split_newlines and ch == "\n"):
                    s = "".join(buf).strip()
                    if s:
                        segs.append(s)
                    buf = []
                    i += 1
                    continue
                if ch in ("&", "|") and i + 1 < n and cmd[i + 1] == ch:
                    s = "".join(buf).strip()
                    if s:
                        segs.append(s)
                    buf = []
                    i += 2
                    continue
                if split_background and ch == "&":
                    prev_ch = cmd[i - 1] if i > 0 else ""
                    next_ch = cmd[i + 1] if i + 1 < n else ""
                    if prev_ch not in (">", "<", "|") and next_ch != ">" and (
                        prev_ch.isspace() or next_ch.isspace() or next_ch == ""
                    ):
                        s = "".join(buf).strip()
                        if s:
                            segs.append(s)
                        buf = []
                        i += 1
                        continue
        buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        segs.append(tail)
    return segs


def split_pipe_stages(seg: str, *, track_all_parens: bool = False) -> list[str]:
    """Split a single shell chain segment on unquoted `|` / `|&` (outside quotes, `$'...'`, backticks, & subshells)."""
    if "|" not in seg:
        s = seg.strip()
        return [s] if s else []
    stages: list[str] = []
    buf: list[str] = []
    in_sq = False
    in_dq = False
    paren_depth = 0
    i = 0
    n = len(seg)
    while i < n:
        ch = seg[i]
        if ch == "\\" and not in_sq and i + 1 < n:
            buf.append(ch)
            buf.append(seg[i + 1])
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
            if ch == "$" and i + 1 < n and seg[i + 1] == "'":
                end = _scan_ansi_c_end(seg, i)
                buf.append(seg[i:end])
                i = end
                continue
            if ch == "`":
                end = _scan_backtick_end(seg, i)
                buf.append(seg[i:end])
                i = end
                continue
            if ch == "$" and i + 1 < n and seg[i + 1] == "(":
                paren_depth += 1
                buf.append("$(")
                i += 2
                continue
            if ch == "(" and (track_all_parens or paren_depth > 0):
                paren_depth += 1
            elif ch == ")" and paren_depth > 0:
                paren_depth -= 1
            if paren_depth == 0 and ch == "|":
                if i + 1 < n and seg[i + 1] == "|":
                    buf.append("||")
                    i += 2
                    continue
                s = "".join(buf).strip()
                if s:
                    stages.append(s)
                buf = []
                i += 2 if (i + 1 < n and seg[i + 1] == "&") else 1
                continue
        buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        stages.append(tail)
    return stages


_LEADING_DECL_KW_RE = LazyPattern(
    r"^\s*(?:local|export|readonly|declare|typeset)(?:\s+-[A-Za-z]+)*\s+"
)
_LEADING_ASSIGN_TOK_RE = LazyPattern(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$")


def split_shell_leading_assignments(seg: str) -> tuple[list[tuple[str, str]], str]:
    """Separate leading `VAR=VAL` shell assignments from any trailing command in `seg`.

    Returns `(assignments, trailing_command)`:
      - Pure assignments (`g="$f"`, `export h="${g}"`, `a=1 b=2`) -> `trailing_command == ""`.
      - Inline env prefixes (`LC_ALL=C sh "$f"`, `A="x y" bash "$f"`) -> `trailing_command == 'sh "$f"'`.
    """
    s = seg.strip()
    if not s:
        return [], ""

    dm = _LEADING_DECL_KW_RE.match(s)
    is_decl = bool(dm)
    pos = dm.end() if dm else 0
    n = len(s)
    assigns: list[tuple[str, str]] = []

    while pos < n:
        while pos < n and s[pos].isspace():
            pos += 1
        if pos >= n:
            break
        tok_start = pos
        in_sq = False
        in_dq = False
        paren_depth = 0
        in_bt = False
        while pos < n:
            ch = s[pos]
            if ch == "\\" and not in_sq and pos + 1 < n:
                pos += 2
                continue
            if ch == "'" and not in_dq and not in_bt:
                in_sq = not in_sq
                pos += 1
                continue
            if ch == '"' and not in_sq and not in_bt:
                in_dq = not in_dq
                pos += 1
                continue
            if ch == "`" and not in_sq:
                in_bt = not in_bt
                pos += 1
                continue
            if not in_sq and not in_bt:
                if ch == "$" and pos + 1 < n and s[pos + 1] == "(":
                    paren_depth += 1
                    pos += 2
                    continue
                if ch == "(" and paren_depth > 0:
                    paren_depth += 1
                    pos += 1
                    continue
                if ch == ")" and paren_depth > 0:
                    paren_depth -= 1
                    pos += 1
                    continue
            if not in_sq and not in_dq and not in_bt and paren_depth == 0 and ch.isspace():
                break
            pos += 1
        tok = s[tok_start:pos]
        am = _LEADING_ASSIGN_TOK_RE.match(tok)
        if am:
            assigns.append((am.group(1), am.group(2)))
        elif is_decl:
            continue
        else:
            return assigns, s[tok_start:].strip()
    return assigns, ""


# ---------------------------------------------------------------------------
# Path Normalization & Temporary Directory Classification
# ---------------------------------------------------------------------------

def _normalize_path_for_temp(path_str: str) -> str:
    s = path_str.strip().strip("\"'").replace("\\", "/")
    if not s:
        return ""
    if s.startswith("//"):
        s = "/" + s.lstrip("/")
    if s.startswith("/"):
        return posixpath.normpath(s)
    if s.startswith(("$", "%")) or _WIN_DRIVE_PREFIX_RE.match(s):
        parts = s.split("/", 1)
        if len(parts) == 2 and parts[1]:
            tail = posixpath.normpath(parts[1])
            if tail == ".":
                return parts[0]
            return f"{parts[0]}/{tail}"
        return s
    return s


def is_temp_dir(path_str: str) -> bool:
    """Return True if `path_str` is a temporary directory (or path inside one)."""
    s = _normalize_path_for_temp(path_str)
    if not s:
        return False
    if s.isascii():
        low = s.lower()
        if "tmp" not in low and "temp" not in low and "shm" not in low and "var/folders" not in low:
            return False
    return bool(TEMP_DIR_EXACT_RE.match(s) or TEMP_DIR_PATH_RE.match(s))


def is_temp_path(path_str: str) -> bool:
    """Return True if `path_str` points to a file/subpath inside a temporary directory."""
    s = _normalize_path_for_temp(path_str)
    if not s:
        return False
    if s.isascii():
        low = s.lower()
        if "tmp" not in low and "temp" not in low and "shm" not in low and "var/folders" not in low:
            return False
    return bool(TEMP_DIR_PATH_RE.match(s))


def norm_exec_target(path_str: str, cur_dir: str = "") -> str:
    """Normalize an executable or file path relative to `cur_dir` (POSIX + Windows + env vars)."""
    s = path_str.strip().strip("\"'").replace("\\", "/")
    if not s or s == "-":
        return ""
    if s.startswith("//"):
        s = "/" + s.lstrip("/")
    is_abs = s.startswith(("/", "~", "$", "%")) or bool(_WIN_DRIVE_PREFIX_RE.match(s))
    if not is_abs and cur_dir:
        s = f"{cur_dir.rstrip('/')}/{s}"
    if s.startswith("//"):
        s = "/" + s.lstrip("/")
    if s.startswith("~/"):
        tail = posixpath.normpath(s[2:])
        return "~" if tail == "." else f"~/{tail}"
    if s.startswith(("$", "%")) or _WIN_DRIVE_PREFIX_RE.match(s):
        parts = s.split("/", 1)
        if len(parts) == 2 and parts[1]:
            tail = posixpath.normpath(parts[1])
            return parts[0] if tail == "." else f"{parts[0]}/{tail}"
        return s
    return posixpath.normpath(s)


# ---------------------------------------------------------------------------
# Wrapper Unwrapper (`env -S`, `builtin`, `command`, `exec`, `nohup`, `timeout`, `sudo`, ...)
# ---------------------------------------------------------------------------

def split_env_s_string(val: str) -> list[str]:
    """Split an `env -S` / `--split-string` argument into argv tokens."""
    import shlex

    try:
        toks = shlex.split(val)
        if toks:
            return toks
    except ValueError:
        pass
    parsed = parse_command_ops(val)
    if parsed and parsed[0].argv:
        return parsed[0].argv
    return val.split()


def strip_leading_wrappers_with_chdir(
    seg: list[str],
    cur_dir: str = "",
    *,
    keep_script_if: Any = None,
) -> tuple[list[str], str]:
    """Strip compound prefixes, env assignments, function/case headers, and wrappers
    while preserving `env -C` / `sudo -D` chdir.

    Handles `env -S`/`--split-string`, `builtin`, `command` (preserving read-only `-v`/`-V`),
    `exec`, `nohup`, `sudo`, `nice`, `stdbuf`, `arch`, `caffeinate`, `timeout`/`gtimeout`,
    `time`, and macOS BSD `script <file> <cmd>`.
    """
    cur = list(seg)
    eff_dir = cur_dir
    i = 0
    n = len(cur)
    env_s_expansions = 0
    while i < n:
        tok = cur[i]
        if tok in _COMPOUND_PREFIX_WORDS or ENV_ASSIGN_RE.match(tok):
            i += 1
            continue
        if tok == "function" and i + 1 < n:
            i += 2
            if i < n and cur[i] == "()":
                i += 1
            if i < n and cur[i] == "{":
                i += 1
            continue
        if _FUNC_NAME_PAREN_RE.match(tok) and i + 1 < n:
            i += 1
            if i < n and cur[i] == "{":
                i += 1
            continue
        if i + 1 < n and cur[i + 1] == "()" and _FUNC_NAME_RE.match(tok):
            i += 2
            if i < n and cur[i] == "{":
                i += 1
            continue
        if tok == "case":
            j = i + 2
            if j < n and cur[j] == "in":
                j += 1
            while j < n and not cur[j].endswith(")"):
                j += 1
            if j < n and cur[j].endswith(")"):
                i = j + 1
                continue
            break
        if tok.endswith(")") and not tok.startswith("((") and not tok.endswith("()") and i + 1 < n:
            i += 1
            continue
        base = exe_name(tok)
        if base == "time":
            i += 1
            while i < n and cur[i] in ("-p", "--"):
                is_dd = cur[i] == "--"
                i += 1
                if is_dd:
                    break
            continue
        if base == "builtin":
            i += 1
            if i < n and cur[i] == "--":
                i += 1
            continue
        if base == "command":
            # `command -v foo` / `command -V foo` is a read-only lookup, NOT execution!
            j = i + 1
            is_lookup = False
            while j < n and cur[j].startswith("-"):
                fl = cur[j]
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
        if base == "env":
            val_flags = _WRAPPER_VAL_FLAGS["env"]
            i += 1
            split_str: str | None = None
            while i < n and cur[i].startswith("-"):
                fl = cur[i]
                if fl == "--":
                    i += 1
                    break
                if fl in ("-C", "--chdir"):
                    if i + 1 < n:
                        eff_dir = norm_exec_target(cur[i + 1], eff_dir)
                        i += 2
                    else:
                        i += 1
                    continue
                if fl.startswith("--chdir="):
                    eff_dir = norm_exec_target(fl.split("=", 1)[1], eff_dir)
                    i += 1
                    continue
                if not fl.startswith("--") and fl.startswith("-C") and len(fl) > 2:
                    eff_dir = norm_exec_target(fl[2:], eff_dir)
                    i += 1
                    continue
                if fl in ("-S", "--split-string"):
                    if i + 1 < n:
                        split_str = cur[i + 1]
                        i += 2
                    else:
                        i += 1
                    break
                if fl.startswith("--split-string="):
                    split_str = fl.split("=", 1)[1]
                    i += 1
                    break
                if not fl.startswith("--") and "S" in fl[1:]:
                    s_pos = fl.find("S", 1)
                    if s_pos < len(fl) - 1:
                        split_str = fl[s_pos + 1 :]
                        i += 1
                    elif i + 1 < n:
                        split_str = cur[i + 1]
                        i += 2
                    else:
                        i += 1
                    break
                if fl in val_flags:
                    i += 2
                    continue
                if not fl.startswith("--") and len(fl) > 2 and f"-{fl[-1]}" in val_flags and "=" not in fl:
                    if fl[-1] == "C" and i + 1 < n:
                        eff_dir = norm_exec_target(cur[i + 1], eff_dir)
                    i += 2
                    continue
                i += 1
            if split_str is not None and env_s_expansions < MAX_UNWRAP_DEPTH:
                env_s_expansions += 1
                expanded = split_env_s_string(split_str)
                cur = expanded + cur[i:]
                i = 0
                n = len(cur)
            continue
        if base in ("nohup", "sudo", "nice", "exec", "stdbuf", "arch", "caffeinate"):
            val_flags = _WRAPPER_VAL_FLAGS.get(base, frozenset())
            i += 1
            while i < n and cur[i].startswith("-"):
                fl = cur[i]
                if fl == "--":
                    i += 1
                    break
                if base == "sudo":
                    if fl in ("-D", "--chdir"):
                        if i + 1 < n:
                            eff_dir = norm_exec_target(cur[i + 1], eff_dir)
                            i += 2
                        else:
                            i += 1
                        continue
                    if fl.startswith("--chdir="):
                        eff_dir = norm_exec_target(fl.split("=", 1)[1], eff_dir)
                        i += 1
                        continue
                    if not fl.startswith("--") and fl.startswith("-D") and len(fl) > 2:
                        eff_dir = norm_exec_target(fl[2:], eff_dir)
                        i += 1
                        continue
                if fl in val_flags:
                    i += 2
                    continue
                if not fl.startswith("--") and len(fl) > 2 and f"-{fl[-1]}" in val_flags and "=" not in fl:
                    if base == "sudo" and fl[-1] == "D" and i + 1 < n:
                        eff_dir = norm_exec_target(cur[i + 1], eff_dir)
                    i += 2
                    continue
                i += 1
            continue
        if base == "script":
            j = i + 1
            has_c_flag = False
            while j < n and cur[j].startswith("-"):
                fl = cur[j]
                if fl == "--":
                    j += 1
                    break
                if fl in ("-c", "--command") or fl.startswith("--command="):
                    has_c_flag = True
                    break
                if fl in ("-t", "--timing"):
                    j += 2
                    continue
                j += 1
            if not has_c_flag and j + 1 < n:
                if keep_script_if is not None and keep_script_if(cur[j], eff_dir):
                    break
                i = j + 1
                continue
            break
        if base in ("timeout", "gtimeout"):
            val_flags = _WRAPPER_VAL_FLAGS[base]
            i += 1
            while i < n and cur[i].startswith("-"):
                fl = cur[i]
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
    return cur[i:], eff_dir


def strip_leading_wrappers(seg: list[str]) -> list[str]:
    """Strip compound shell prefixes, env assignments, and wrapper commands (including `env -S` and `builtin`)."""
    core, _ = strip_leading_wrappers_with_chdir(seg, "")
    return core


# ---------------------------------------------------------------------------
# Unified Per-Interpreter CLI Option Parser
# ---------------------------------------------------------------------------

def parse_interpreter_invocation(exe: str, rest: list[str]) -> InterpreterInvocation:
    """Single source of truth for parsing interpreter CLI options.

    Stops option scanning immediately on `--` or bare `-` (so `sh -s -- -c foo`,
    `python3 - -c '1'`, `node - -e '1'`, `zsh -1c '...'` are classified accurately).
    """
    n = len(rest)

    # 1. POSIX / Unix shells (`sh`, `bash`, `zsh`, `dash`, `ksh`, `ash`, `fish`)
    if exe in ("sh", "bash", "zsh", "dash", "ksh", "ash", "fish"):
        reads_stdin = False
        has_c = False
        i = 0
        while i < n:
            tok = rest[i]
            if tok == "--":
                i += 1
                if has_c:
                    code = rest[i] if i < n else None
                    rem = tuple(rest[i + 1 :]) if i + 1 <= n else ()
                    return InterpreterInvocation("inline", inline_code=code, remaining_args=rem)
                if reads_stdin or i >= n or rest[i] == "-":
                    return InterpreterInvocation("stdin", reads_stdin_flag=reads_stdin)
                return InterpreterInvocation("file", script_file=rest[i], remaining_args=tuple(rest[i + 1 :]))
            if tok == "-":
                if has_c:
                    code = rest[i + 1] if i + 1 < n else None
                    rem = tuple(rest[i + 2 :]) if i + 2 <= n else ()
                    return InterpreterInvocation("inline", inline_code=code, remaining_args=rem)
                if reads_stdin or i + 1 >= n or rest[i + 1] == "-":
                    return InterpreterInvocation("stdin", reads_stdin_flag=True)
                return InterpreterInvocation("file", script_file=rest[i + 1], remaining_args=tuple(rest[i + 2 :]))
            if tok in _SHELL_VAL_FLAGS:
                i += 2
                continue
            if tok.startswith(("--rcfile=", "--init-file=")):
                i += 1
                continue
            if exe == "fish":
                if tok.startswith("--command="):
                    return InterpreterInvocation("inline", inline_code=tok.split("=", 1)[1], remaining_args=tuple(rest[i + 1 :]))
                if tok in ("-c", "--command"):
                    code = rest[i + 1] if i + 1 < n else None
                    rem = tuple(rest[i + 2 :]) if i + 2 <= n else ()
                    return InterpreterInvocation("inline", inline_code=code, remaining_args=rem)
            if tok in ("-c", "--command") or (
                tok.startswith("-")
                and not tok.startswith("--")
                and len(tok) > 1
                and tok[1:].isalnum()
                and "c" in tok[1:]
                and not tok.startswith(("-o", "-O"))
            ):
                has_c = True
                if tok.startswith("-") and not tok.startswith("--"):
                    if "s" in tok[1:]:
                        reads_stdin = True
                    if tok[-1] in ("o", "O") and i + 1 < n:
                        i += 2
                        continue
                i += 1
                continue
            if tok.startswith(("-", "+")) and len(tok) > 1:
                if tok.startswith("-") and not tok.startswith("--"):
                    if tok[1] in ("o", "O"):
                        i += 1
                        continue
                    if "s" in tok[1:]:
                        reads_stdin = True
                    if tok[-1] in ("o", "O") and i + 1 < n:
                        i += 2
                        continue
                i += 1
                continue
            if has_c:
                return InterpreterInvocation("inline", inline_code=tok, remaining_args=tuple(rest[i + 1 :]))
            if reads_stdin:
                return InterpreterInvocation("stdin", reads_stdin_flag=True, remaining_args=tuple(rest[i:]))
            return InterpreterInvocation("file", script_file=tok, remaining_args=tuple(rest[i + 1 :]))
        if has_c:
            return InterpreterInvocation("inline", inline_code=None)
        return InterpreterInvocation("stdin", reads_stdin_flag=reads_stdin)

    # 2. PowerShell (`pwsh`, `powershell`)
    if exe in ("pwsh", "powershell"):
        i = 0
        while i < n:
            tok = rest[i]
            low = tok.lower()
            if tok == "-":
                return InterpreterInvocation("stdin", reads_stdin_flag=True)
            if low in ("-c:-", "-command:-", "--command:-", "-c=-", "-command=-", "--command=-"):
                return InterpreterInvocation("stdin", reads_stdin_flag=True, remaining_args=tuple(rest[i + 1 :]))
            if low in ("-c", "-command", "--command"):
                if i + 1 < n and rest[i + 1] == "-":
                    return InterpreterInvocation("stdin", reads_stdin_flag=True, remaining_args=tuple(rest[i + 2 :]))
                code = rest[i + 1] if i + 1 < n else None
                return InterpreterInvocation("inline", inline_code=code, remaining_args=tuple(rest[i + 2 :]))
            if low in ("-f", "-file", "--file"):
                if i + 1 < n and rest[i + 1] != "-":
                    return InterpreterInvocation("file", script_file=rest[i + 1], remaining_args=tuple(rest[i + 2 :]))
                return InterpreterInvocation("stdin", reads_stdin_flag=True)
            if low in _PWSH_VAL_FLAGS:
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
            return InterpreterInvocation("file", script_file=tok, remaining_args=tuple(rest[i + 1 :]))
        return InterpreterInvocation("stdin")

    if exe in ("iex", "invoke-expression"):
        return InterpreterInvocation("stdin")

    # 3. Python (`python`, `python3`)
    if exe in ("python", "python3"):
        i = 0
        while i < n:
            tok = rest[i]
            if tok == "-":
                return InterpreterInvocation("stdin", reads_stdin_flag=True, remaining_args=tuple(rest[i + 1 :]))
            if tok == "--":
                i += 1
                if i >= n or rest[i] == "-":
                    return InterpreterInvocation("stdin", reads_stdin_flag=True)
                return InterpreterInvocation("file", script_file=rest[i], remaining_args=tuple(rest[i + 1 :]))
            if tok in _PY_LONG_VAL_FLAGS:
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
                    if ch == "c":
                        attached = tok[j + 1 :]
                        if attached:
                            return InterpreterInvocation("inline", inline_code=attached, remaining_args=tuple(rest[i + 1 :]))
                        code = rest[i + 1] if i + 1 < n else None
                        return InterpreterInvocation("inline", inline_code=code, remaining_args=tuple(rest[i + 2 :]))
                    if ch == "m":
                        attached = tok[j + 1 :]
                        if attached:
                            return InterpreterInvocation("module", module_name=attached, remaining_args=tuple(rest[i + 1 :]))
                        mod = rest[i + 1] if i + 1 < n else None
                        return InterpreterInvocation("module", module_name=mod, remaining_args=tuple(rest[i + 2 :]))
                    if ch in _PY_SHORT_VAL_CHARS:
                        if j + 1 < len(tok):
                            break
                        consumed_next = True
                        break
                    j += 1
                i += 2 if consumed_next else 1
                continue
            return InterpreterInvocation("file", script_file=tok, remaining_args=tuple(rest[i + 1 :]))
        return InterpreterInvocation("stdin")

    # 4. Node.js (`node`)
    if exe == "node":
        inline_parts: list[str] = []
        i = 0
        while i < n:
            tok = rest[i]
            if tok == "-":
                if inline_parts:
                    return InterpreterInvocation("inline", inline_code="\n".join(inline_parts), remaining_args=tuple(rest[i:]))
                return InterpreterInvocation("stdin", reads_stdin_flag=True, remaining_args=tuple(rest[i + 1 :]))
            if tok == "--":
                i += 1
                if inline_parts:
                    return InterpreterInvocation("inline", inline_code="\n".join(inline_parts), remaining_args=tuple(rest[i:]))
                if i >= n or rest[i] == "-":
                    return InterpreterInvocation("stdin", reads_stdin_flag=True)
                return InterpreterInvocation("file", script_file=rest[i], remaining_args=tuple(rest[i + 1 :]))
            if tok in ("-e", "--eval", "-p", "--print", "-pe", "-ep"):
                if i + 1 < n:
                    inline_parts.append(rest[i + 1])
                    i += 2
                else:
                    return InterpreterInvocation("inline", inline_code=None)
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
                return InterpreterInvocation("inline", inline_code="\n".join(inline_parts), remaining_args=tuple(rest[i:]))
            return InterpreterInvocation("file", script_file=tok, remaining_args=tuple(rest[i + 1 :]))
        if inline_parts:
            return InterpreterInvocation("inline", inline_code="\n".join(inline_parts))
        return InterpreterInvocation("stdin")

    # 5. Bun (`bun`)
    if exe == "bun":
        inline_parts = []
        i = 0
        saw_run = False
        while i < n:
            tok = rest[i]
            if tok == "-":
                if inline_parts:
                    return InterpreterInvocation("inline", inline_code="\n".join(inline_parts), remaining_args=tuple(rest[i:]))
                return InterpreterInvocation("stdin", reads_stdin_flag=True, remaining_args=tuple(rest[i + 1 :]))
            if tok == "--":
                i += 1
                if inline_parts:
                    return InterpreterInvocation("inline", inline_code="\n".join(inline_parts), remaining_args=tuple(rest[i:]))
                if i >= n or rest[i] == "-":
                    return InterpreterInvocation("stdin", reads_stdin_flag=True)
                return InterpreterInvocation("file", script_file=rest[i], remaining_args=tuple(rest[i + 1 :]))
            if tok in ("-e", "--eval", "-p", "--print"):
                if i + 1 < n:
                    inline_parts.append(rest[i + 1])
                    i += 2
                else:
                    return InterpreterInvocation("inline", inline_code=None)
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
                return InterpreterInvocation("inline", inline_code="\n".join(inline_parts), remaining_args=tuple(rest[i:]))
            return InterpreterInvocation("file", script_file=tok, remaining_args=tuple(rest[i + 1 :]))
        if inline_parts:
            return InterpreterInvocation("inline", inline_code="\n".join(inline_parts))
        return InterpreterInvocation("stdin")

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
                    return InterpreterInvocation("inline", inline_code=code, remaining_args=tuple(rest[i + 1 :]))
                if i >= n or rest[i] == "-":
                    return InterpreterInvocation("stdin", reads_stdin_flag=True)
                return InterpreterInvocation("file", script_file=rest[i], remaining_args=tuple(rest[i + 1 :]))
            if tok == "-":
                if sub == "eval":
                    return InterpreterInvocation("stdin", reads_stdin_flag=True)
                return InterpreterInvocation("stdin", reads_stdin_flag=True, remaining_args=tuple(rest[i + 1 :]))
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
                    return InterpreterInvocation("subcommand", remaining_args=tuple(rest[i:]))
                return InterpreterInvocation("file", script_file=tok, remaining_args=tuple(rest[i + 1 :]))
            if sub == "eval":
                return InterpreterInvocation("inline", inline_code=tok, remaining_args=tuple(rest[i + 1 :]))
            if sub == "repl":
                return InterpreterInvocation("stdin", reads_stdin_flag=True)
            return InterpreterInvocation("file", script_file=tok, remaining_args=tuple(rest[i + 1 :]))
        return InterpreterInvocation("stdin")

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
                    return InterpreterInvocation("inline", inline_code="\n".join(inline_parts), remaining_args=tuple(rest[i:]))
                return InterpreterInvocation("stdin", reads_stdin_flag=True, remaining_args=tuple(rest[i + 1 :]))
            if tok == "--":
                i += 1
                if inline_parts:
                    return InterpreterInvocation("inline", inline_code="\n".join(inline_parts), remaining_args=tuple(rest[i:]))
                if i >= n or rest[i] == "-":
                    return InterpreterInvocation("stdin", reads_stdin_flag=True)
                return InterpreterInvocation("file", script_file=rest[i], remaining_args=tuple(rest[i + 1 :]))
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
                return InterpreterInvocation("inline", inline_code="\n".join(inline_parts), remaining_args=tuple(rest[i:]))
            return InterpreterInvocation("file", script_file=tok, remaining_args=tuple(rest[i + 1 :]))
        if inline_parts:
            return InterpreterInvocation("inline", inline_code="\n".join(inline_parts))
        return InterpreterInvocation("stdin")

    # 8. PHP (`php`)
    if exe == "php":
        inline_parts = []
        i = 0
        while i < n:
            tok = rest[i]
            if tok == "-":
                if inline_parts:
                    return InterpreterInvocation("inline", inline_code="\n".join(inline_parts), remaining_args=tuple(rest[i:]))
                return InterpreterInvocation("stdin", reads_stdin_flag=True, remaining_args=tuple(rest[i + 1 :]))
            if tok == "--":
                i += 1
                if inline_parts:
                    return InterpreterInvocation("inline", inline_code="\n".join(inline_parts), remaining_args=tuple(rest[i:]))
                if i >= n or rest[i] == "-":
                    return InterpreterInvocation("stdin", reads_stdin_flag=True)
                return InterpreterInvocation("file", script_file=rest[i], remaining_args=tuple(rest[i + 1 :]))
            if tok in ("-r", "-R", "-B", "-E", "--run"):
                if i + 1 < n:
                    inline_parts.append(rest[i + 1])
                    i += 2
                else:
                    return InterpreterInvocation("inline", inline_code=None)
                continue
            if tok.startswith(("-r", "-R")) and len(tok) > 2:
                inline_parts.append(tok[2:])
                i += 1
                continue
            if tok in ("-f", "-F", "--file"):
                if i + 1 < n and rest[i + 1] != "-":
                    return InterpreterInvocation("file", script_file=rest[i + 1], remaining_args=tuple(rest[i + 2 :]))
                return InterpreterInvocation("stdin", reads_stdin_flag=True)
            if tok in _PHP_VAL_FLAGS:
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
            if inline_parts:
                return InterpreterInvocation("inline", inline_code="\n".join(inline_parts), remaining_args=tuple(rest[i:]))
            return InterpreterInvocation("file", script_file=tok, remaining_args=tuple(rest[i + 1 :]))
        if inline_parts:
            return InterpreterInvocation("inline", inline_code="\n".join(inline_parts))
        return InterpreterInvocation("stdin")

    # 9. macOS `osascript`
    if exe == "osascript":
        inline_parts = []
        i = 0
        while i < n:
            tok = rest[i]
            if tok == "-":
                if inline_parts:
                    return InterpreterInvocation("inline", inline_code="\n".join(inline_parts), remaining_args=tuple(rest[i:]))
                return InterpreterInvocation("stdin", reads_stdin_flag=True, remaining_args=tuple(rest[i + 1 :]))
            if tok == "--":
                i += 1
                if inline_parts:
                    return InterpreterInvocation("inline", inline_code="\n".join(inline_parts), remaining_args=tuple(rest[i:]))
                if i >= n or rest[i] == "-":
                    return InterpreterInvocation("stdin", reads_stdin_flag=True)
                return InterpreterInvocation("file", script_file=rest[i], remaining_args=tuple(rest[i + 1 :]))
            if tok == "-e":
                if i + 1 < n:
                    inline_parts.append(rest[i + 1])
                    i += 2
                else:
                    return InterpreterInvocation("inline", inline_code=None)
                continue
            if tok.startswith("-e") and len(tok) > 2:
                inline_parts.append(tok[2:])
                i += 1
                continue
            if tok in ("-l", "-s"):
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
            if inline_parts:
                return InterpreterInvocation("inline", inline_code="\n".join(inline_parts), remaining_args=tuple(rest[i:]))
            return InterpreterInvocation("file", script_file=tok, remaining_args=tuple(rest[i + 1 :]))
        if inline_parts:
            return InterpreterInvocation("inline", inline_code="\n".join(inline_parts))
        return InterpreterInvocation("stdin")

    # 10. `source` / `.`
    if exe in ("source", "."):
        i = 0
        while i < n and rest[i] == "--":
            i += 1
        if i < n:
            return InterpreterInvocation("file", script_file=rest[i], remaining_args=tuple(rest[i + 1 :]))
        return InterpreterInvocation("stdin")

    return InterpreterInvocation("file", script_file=rest[0] if rest else None)


_parse_interpreter_invocation = parse_interpreter_invocation


# ---------------------------------------------------------------------------
# Fetch Flag Classification & Destination URL/Host Extraction
# ---------------------------------------------------------------------------

def extract_fetch_positionals(exe: str, rest: list[str]) -> list[str]:
    """Return non-flag positional arguments for `curl`/`wget` while skipping value-flag operands."""
    val_flags = CURL_VAL_FLAGS if exe == "curl" else (WGET_VAL_FLAGS if exe == "wget" else frozenset())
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
        if tok in val_flags or (tok.startswith("--") and tok.lower() in val_flags):
            i += 2
            continue
        # Combined curl short flags ending in a value-taking flag (e.g. `-fsSLo /tmp/a`, `-fsSLu user:pw`, `-fsSLe ref`)
        if (
            exe == "curl"
            and tok.startswith("-")
            and not tok.startswith("--")
            and len(tok) > 2
            and tok[-1] in CURL_SHORT_VAL_CHARS
            and all(c in CURL_BOOL_SHORT_FLAGS for c in tok[1:-1])
        ):
            i += 2
            continue
        if (
            exe == "wget"
            and tok.startswith("-")
            and not tok.startswith("--")
            and len(tok) > 2
            and tok[-1] in ("O", "P")
            and all(c in WGET_BOOL_SHORT_FLAGS for c in tok[1:-1])
        ):
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        pos.append(tok)
        i += 1
    return pos


def extract_fetch_url_targets(exe: str, rest: list[str]) -> list[str]:
    """Extract destination URL/host arguments for fetch tools, ignoring headers/referer/data flags."""
    if exe == "curl":
        targets = extract_fetch_positionals(exe, rest)
        i = 0
        while i < len(rest):
            tok = rest[i]
            if tok == "--":
                break
            low = tok.lower()
            if low == "--url" and i + 1 < len(rest):
                targets.append(rest[i + 1])
                i += 2
                continue
            if low.startswith("--url="):
                targets.append(tok.split("=", 1)[1])
            i += 1
        return targets

    if exe == "wget":
        return extract_fetch_positionals(exe, rest)

    if exe in ("iwr", "irm", "invoke-webrequest", "invoke-restmethod"):
        targets = []
        i = 0
        while i < len(rest):
            tok = rest[i]
            low = tok.lower()
            if low in ("-uri", "--uri") and i + 1 < len(rest):
                targets.append(rest[i + 1])
                i += 2
                continue
            if low.startswith(("-uri=", "--uri=")):
                targets.append(tok.split("=", 1)[1])
                i += 1
                continue
            if low in PWSH_FETCH_VAL_FLAGS:
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
            targets.append(tok)
            i += 1
        return targets

    # BSD `fetch` or generic fetcher
    fetch_val = frozenset({"-o", "-T", "-w", "-B", "-S", "--user-agent", "--referer"})
    targets = []
    i = 0
    after_dd = False
    while i < len(rest):
        tok = rest[i]
        if after_dd:
            targets.append(tok)
            i += 1
            continue
        if tok == "--":
            after_dd = True
            i += 1
            continue
        if tok in fetch_val:
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        targets.append(tok)
        i += 1
    return targets


def extract_command_fetch_targets(cmd: str) -> list[str]:
    """Parse a shell command with full wrapper/quote awareness (`env -S`, `builtin`, `$'...'`, etc.)
    and return all fetch destination URL/host targets."""
    targets: list[str] = []
    for op in parse_command_ops(cmd):
        core = strip_leading_wrappers(op.argv)
        if not core:
            continue
        exe = exe_name(core[0])
        if exe not in FETCH_BINS:
            continue
        targets.extend(extract_fetch_url_targets(exe, core[1:]))
    return targets


def has_non_loopback_fetch_target(cmd: str, *, allow_unspecified: bool = True) -> bool:
    """Return True unless every fetch target (explicit or schemeless) is strictly loopback."""
    targets = extract_command_fetch_targets(cmd)
    if targets:
        return any(
            not is_strict_loopback_target(t, allow_unspecified=allow_unspecified)
            for t in targets
        )

    urls = extract_urls(cmd)
    if any(not is_loopback_url(u, allow_unspecified=allow_unspecified) for u in urls):
        return True
    stripped = URL_RE.sub(" ", cmd)
    for raw_tok in stripped.split():
        clean = raw_tok.strip("\"'`()[]<>,;")
        if not clean or clean.startswith((".", "/", "~", "$", "%", "-")):
            continue
        authority = clean.split("/", 1)[0]
        host_part = authority.rsplit("@", 1)[-1]
        host = extract_authority_host(host_part)
        if is_loopback_host(host, allow_unspecified=allow_unspecified):
            continue
        if SCHEMELESS_HOST_RE.match(host_part) and ("/" in clean or host_part.count(".") >= 2):
            return True
    return not urls


def extract_attached_short_out(exe: str, tok: str) -> tuple[str | None, str | None]:
    """Extract attached output file or dir from compact short flags like `-o/tmp/a`, `-fsSLo/tmp/a`, `-qO/tmp/a`, `-P/tmp`."""
    if not tok.startswith("-") or tok.startswith("--") or len(tok) <= 2:
        return None, None
    if exe == "curl":
        if tok[:2] == "-o":
            return tok[2:], None
        o_idx = tok.find("o", 1)
        if o_idx != -1 and o_idx < len(tok) - 1:
            prefix = tok[1:o_idx]
            if prefix and all(c in CURL_BOOL_SHORT_FLAGS for c in prefix):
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
                if prefix and all(c in WGET_BOOL_SHORT_FLAGS for c in prefix):
                    val = tok[idx + 1 :]
                    return (val, None) if ch == "O" else (None, val)
                break
            if ch not in WGET_BOOL_SHORT_FLAGS:
                break
    else:
        if tok[:2] in ("-o", "-O"):
            return tok[2:], None
        if tok[:2] == "-P":
            return None, tok[2:]
    return None, None


def is_network_stream_fetch(exe: str, rest: list[str]) -> bool:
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
            return True
        return not is_loopback_host(host, allow_unspecified=True)

    if exe == "openssl":
        if not rest or rest[0].lower() != "s_client":
            return False
        i = 1
        while i < len(rest):
            tok = rest[i]
            if tok == "-connect" and i + 1 < len(rest):
                target = rest[i + 1]
                host = target.rsplit(":", 1)[0]
                return not is_loopback_host(host, allow_unspecified=True)
            if tok.startswith("-connect="):
                target = tok.split("=", 1)[1]
                host = target.rsplit(":", 1)[0]
                return not is_loopback_host(host, allow_unspecified=True)
            i += 1
        return False

    if exe == "socat":
        joined = " ".join(rest)
        for m in _SOCAT_NET_ADDR_RE.finditer(joined):
            host = m.group(1)
            if not is_loopback_host(host, allow_unspecified=True):
                return True
        return False

    return False


def parse_xargs_command(rest: list[str]) -> tuple[list[str], str | None]:
    """Return `(target_command_argv, replace_str)` from `xargs` arguments (including BSD `-J`)."""
    replace_str: str | None = None
    i = 0
    n = len(rest)
    while i < n:
        tok = rest[i]
        if tok == "--":
            return rest[i + 1 :], replace_str
        if tok in ("-I", "-J", "--replace"):
            if i + 1 < n:
                replace_str = rest[i + 1]
                i += 2
                continue
            i += 1
            continue
        if tok.startswith(("-I", "-J")) and len(tok) > 2:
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


# ---------------------------------------------------------------------------
# Precompiled `mktemp` Variable-Tracking Helpers (Zero Dynamic `rf'...'` Loops)
# ---------------------------------------------------------------------------

_PIPE_WRAPPER_PREFIX_STR = (
    r"(?:"
    r"(?:(?:/[A-Za-z0-9._+-]+){1,16}/)?sudo\s+(?:(?:-[ugUhprRtCDT]|--(?:user|group|host|prompt|role|type|chdir))\s+[^\s;|&]+\s+|-[A-Za-z0-9_-]+(?:=[^\s;|&]+)?\s+){0,6}|"
    r"(?:(?:/[A-Za-z0-9._+-]+){1,16}/)?env\s+(?:(?:-[uCS]|--(?:unset|chdir|split-string))\s+[^\s;|&]+\s+|-[A-Za-z0-9_-]+(?:=[^\s;|&]+)?\s+){0,6}|"
    r"(?:(?:/[A-Za-z0-9._+-]+){1,16}/)?command\s+(?:-[pvV]+\s+){0,4}|"
    r"(?:(?:/[A-Za-z0-9._+-]+){1,16}/)?builtin\s+(?:--\s+)?|"
    r"(?:(?:/[A-Za-z0-9._+-]+){1,16}/)?exec\s+(?:-a\s+[^\s;|&]+\s+|-[cl]+\s+){0,4}|"
    r"[A-Za-z_][A-Za-z0-9_]*=[^\s;|&]*\s+"
    r"){0,6}"
)
_ABS_BIN_PREFIX_STR = r"(?:(?:/[^\s/;&|()]+){1,16}/)?"
_ANY_BIN_PREFIX_STR = r"(?:(?:/?[^\s/;&|()]+/){1,16})?"

_GEN_VREF_CAPTURE = (
    r"""["']?\$(?:([A-Za-z_][A-Za-z0-9_]*)(?![A-Za-z0-9_])"""
    r"""|\{([A-Za-z_][A-Za-z0-9_]*)(?:%%?/|(?::?[-=][^}]*)?)?\})["']?"""
)
_GEN_VPATH_CAPTURE = (
    r"""["']?\$(?:([A-Za-z_][A-Za-z0-9_]*)(?![A-Za-z0-9_])"""
    r"""|\{([A-Za-z_][A-Za-z0-9_]*)(?:%%?/|(?::?[-=][^}]*)?)?\})"""
    r"""(?:[/._-][^\s"';&|]+)?["']?"""
)

MKTEMP_VAR_ASSIGN_RE = LazyPattern(
    r"(?:^|[;&|(\s])(?:(?:local|export|readonly|declare|typeset)\s+(?:-[A-Za-z]+\s+)*)?"
    r"([A-Za-z_][A-Za-z0-9_]*)=[\"']?(?:\$\(|`)\s*" + _ANY_BIN_PREFIX_STR + r"mktemp\b",
    re.IGNORECASE,
)
SHELL_UNSET_SEG_RE = LazyPattern(r"^\s*unset\s+(?:-[a-zA-Z]+\s+)*(.+?)\s*$")

_MKTEMP_RHS_VAR_RE = LazyPattern(
    r"^\$(?:([A-Za-z_][A-Za-z0-9_]*)(?=$|[^A-Za-z0-9_\s])"
    r"|\{([A-Za-z_][A-Za-z0-9_]*)(?:%%?/|(?::?[-=][^}]*)?)?\}(?=$|[^\s]))"
)
_MKTEMP_VPATH_RE = LazyPattern(_GEN_VPATH_CAPTURE)
_MKTEMP_FETCH_KW_RE = LazyPattern(r"(?i)\b(?:curl|wget|fetch)\b")
_MKTEMP_FETCH_TAIL_RE = LazyPattern(
    r"(?i)(?:(?:-[A-Za-z]*[oOP]|--output|--output-document|--directory-prefix|>>?)\s*=?\s*"
    + _GEN_VPATH_CAPTURE
    + r"|\|\s*tee\s+(?:-a\s+)?"
    + _GEN_VPATH_CAPTURE
    + r")"
)
_MKTEMP_DECODE_KW_RE = LazyPattern(r"(?i)(?:\bbase64\s+(?:-d|--decode|-D)\b|\bxxd\s+-r\b)")
_MKTEMP_DECODE_TAIL_RE = LazyPattern(
    r"(?i)(?:>>?\s*" + _GEN_VPATH_CAPTURE + r"|\|\s*tee\s+(?:-a\s+)?" + _GEN_VPATH_CAPTURE + r")"
)
_MKTEMP_WRITE_RE = LazyPattern(
    r"(?i)(?:(?<![<>=-])>>?\s*" + _GEN_VPATH_CAPTURE + r"|\btee\s+(?:-a\s+)?" + _GEN_VPATH_CAPTURE + r")"
)
_MKTEMP_CHMOD_KW_RE = LazyPattern(r"(?i)\bchmod\b")
_MKTEMP_CHMOD_EXEC_RE = LazyPattern(r"(?i)(?:\+[a-z]*x|\b0?[1357][0-7]{2}\b)")
_MKTEMP_CD_RE = LazyPattern(r"(?i)\bcd\s+" + _GEN_VREF_CAPTURE + r"(?=$|[\s;&|])")
_MKTEMP_CD_RUN_RE = LazyPattern(r"(?:^|[;&|]\s*)\./[^\s;&|]+")
_MKTEMP_REDIR_IN_RE = LazyPattern(r"<\s*" + _GEN_VPATH_CAPTURE)
_MKTEMP_PIPE_READER_RE = LazyPattern(r"(?i)\b(?:cat|head|tail|sed|awk|tr|base64\s+(?:-d|--decode|-D))\b")
_MKTEMP_PIPE_INTERP_RE = LazyPattern(
    r"(?i)^\s*"
    + _PIPE_WRAPPER_PREFIX_STR
    + r"(?:(?:/[A-Za-z0-9._+-]+){1,16}/)?(?:ba?sh|zsh|sh|dash|ksh|ash|fish|python3?(?:\.\d+)?|node|perl|ruby|php)\b"
)
_MKTEMP_JSON_TOOL_RE = LazyPattern(r"(?i)^\s*python3?\s+-m\s+json\.tool\b")
_MKTEMP_CMDSUB_HEAD_RE = LazyPattern(
    r"(?i)\b(?:eval|ba?sh|zsh|sh|dash|ksh|ash)\b(?:\s+-[A-Za-z0-9-]+){0,8}\s+[\"']?(?:\$\(|`)"
)
_MKTEMP_CMDSUB_HEAD_CAT_RE = LazyPattern(r"(?i)^\s*(?:cat|<)\s*" + _GEN_VPATH_CAPTURE)
_MKTEMP_CAT_KW_RE = LazyPattern(r"(?i)\bcat\b")
_MKTEMP_EXEC_INTERP_RE = LazyPattern(
    r"(?i)(?:^|[;&|(]|\b(?:then|do|else)\b|^\s*-\s+)\s*"
    r"(?:(?:"
    + _PIPE_WRAPPER_PREFIX_STR
    + r")?"
    + _ABS_BIN_PREFIX_STR
    + r"(?:ba?sh|zsh|sh|dash|ksh|ash|fish|source|python3?|node|perl|ruby|eval)\b(?:\s+-[A-Za-z0-9-]+){0,8}|\.)"
    r"\s+(?:<\s*)?"
    + _GEN_VPATH_CAPTURE
    + r"(?=$|[\s;&|)`])"
)
_MKTEMP_DIRECT_RUN_RE = LazyPattern(r"(?:^|[;&|]\s*)" + _GEN_VPATH_CAPTURE + r"(?=$|[\s;&|)`])")


def _matched_var(m: re.Match[str]) -> str:
    for grp in m.groups():
        if grp is not None:
            return grp
    return ""


def extract_leading_var_ref(path_str: str) -> str | None:
    """Extract the leading shell variable name from `$var`, `$var/...`, `${var}`, or `${var}/...`."""
    s = path_str.strip().strip("\"'")
    if not s.startswith("$"):
        return None
    m = _LEADING_VAR_REF_RE.match(s)
    if not m:
        return None
    return m.group(1) or m.group(2)


def mktemp_var_ref_hop(path_str: str, mktemp_vars: dict[str, int] | set[str]) -> int | None:
    """Return the alias hop depth if `path_str` expands a tracked `mktemp`/temp variable, else None."""
    if not mktemp_vars:
        return None
    var = extract_leading_var_ref(path_str)
    if not var:
        return None
    if isinstance(mktemp_vars, dict):
        return mktemp_vars.get(var)
    return 0 if var in mktemp_vars else None


def is_mktemp_var_ref(path_str: str, mktemp_vars: dict[str, int] | set[str]) -> bool:
    """True when `path_str` expands a variable previously assigned from `mktemp` or a temp path."""
    return mktemp_var_ref_hop(path_str, mktemp_vars) is not None


def update_mktemp_vars(argv: list[str], mktemp_vars: dict[str, int]) -> None:
    """Track `mktemp` and temp-path variables across tokenized `argv`, propagating aliases up to `MAX_MKTEMP_ALIAS_HOPS`."""
    if not argv:
        return
    cmd0 = exe_name(argv[0])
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
        tok = argv[idx]
        if "=" not in tok:
            break
        m = VAR_ASSIGN_RE.match(tok)
        if not m:
            break
        var_name, val = m.group(1), m.group(2)
        if MKTEMP_ASSIGN_VAL_RE.match(val) or is_temp_path(val) or is_temp_dir(val):
            mktemp_vars[var_name] = 0
        else:
            src_hop = mktemp_var_ref_hop(val, mktemp_vars)
            if src_hop is not None:
                if src_hop < MAX_MKTEMP_ALIAS_HOPS:
                    mktemp_vars[var_name] = src_hop + 1
                else:
                    mktemp_vars.pop(var_name, None)
            else:
                mktemp_vars.pop(var_name, None)
        idx += 1


def extract_rhs_var_ref(rhs: str) -> str | None:
    """Return the leading expanded variable name in a shell assignment RHS (rejecting single-quoted literals)."""
    raw = rhs.strip()
    if not raw or (raw.startswith("'") and raw.endswith("'")):
        return None
    inner = raw.strip('"')
    if not inner.startswith("$"):
        return None
    m = _MKTEMP_RHS_VAR_RE.match(inner)
    if not m:
        return None
    return m.group(1) or m.group(2)


def rhs_mktemp_source_var(rhs: str, tracked_vars: Any) -> str | None:
    """O(1) lookup returning source variable name if assignment RHS expands a tracked `mktemp` variable."""
    if not tracked_vars:
        return None
    var = extract_rhs_var_ref(rhs)
    if var and var in tracked_vars:
        return var
    return None


def extract_mktemp_assign_var(seg: str) -> str | None:
    """Return assigned variable name if `seg` assigns `var=$(mktemp ...)` or ``var=`mktemp ...` ``."""
    if "mktemp" not in seg.lower():
        return None
    m = MKTEMP_VAR_ASSIGN_RE.search(seg)
    return m.group(1) if m else None


def extract_unset_vars(seg: str) -> list[str]:
    """Return variable names cleared by an `unset ...` segment."""
    if "unset" not in seg:
        return []
    m = SHELL_UNSET_SEG_RE.match(seg)
    if not m:
        return []
    return [tok.strip("\"'") for tok in m.group(1).split() if tok.strip("\"'")]


def has_cd_relative_exec(seg: str) -> bool:
    """Return True if `seg` executes a relative `./...` binary/script."""
    return "./" in seg and bool(_MKTEMP_CD_RUN_RE.search(seg))


def match_mktemp_segment_ops(
    seg: str,
    tracked_vars: Any,
    *,
    pipe_stages: list[str] | None = None,
) -> dict[str, MktempVarOps]:
    """Evaluate fetch/decode/write/chmod/cd/exec operations on `tracked_vars` in `seg`
    using ONLY static precompiled regexes (zero per-variable `rf'...'` compilation).

    Returns `{var_name: MktempVarOps}` for every tracked variable referenced by any
    recognized action in `seg`.
    """
    if not tracked_vars or "$" not in seg:
        return {}

    seg_low = seg.lower()
    flags: dict[str, list[bool]] = {}

    def _mark(var: str, idx: int) -> None:
        if var and var in tracked_vars:
            rec = flags.get(var)
            if rec is None:
                rec = [False, False, False, False, False, False, False, False, False]
                flags[var] = rec
            rec[idx] = True

    # 0: fetched, 1: decoded, 2: written, 3: chmodded, 4: cd_into,
    # 5: exec_interp, 6: pipe_exec, 7: cmdsub_exec, 8: direct_run
    if "curl" in seg_low or "wget" in seg_low or "fetch" in seg_low:
        fm = _MKTEMP_FETCH_KW_RE.search(seg)
        if fm:
            for m in _MKTEMP_FETCH_TAIL_RE.finditer(seg, fm.end()):
                v = _matched_var(m)
                _mark(v, 0)
                _mark(v, 2)

    if "base64" in seg_low or "xxd" in seg_low:
        dm = _MKTEMP_DECODE_KW_RE.search(seg)
        if dm:
            for m in _MKTEMP_DECODE_TAIL_RE.finditer(seg, dm.end()):
                v = _matched_var(m)
                _mark(v, 1)
                _mark(v, 2)

    if ">" in seg or "tee" in seg_low:
        for m in _MKTEMP_WRITE_RE.finditer(seg):
            _mark(_matched_var(m), 2)

    if "chmod" in seg_low:
        cm = _MKTEMP_CHMOD_KW_RE.search(seg)
        if cm:
            xm = _MKTEMP_CHMOD_EXEC_RE.search(seg, cm.end())
            if xm:
                for m in _MKTEMP_VPATH_RE.finditer(seg, xm.end()):
                    _mark(_matched_var(m), 3)

    if "cd" in seg_low:
        for m in _MKTEMP_CD_RE.finditer(seg):
            _mark(_matched_var(m), 4)

    for m in _MKTEMP_EXEC_INTERP_RE.finditer(seg):
        _mark(_matched_var(m), 5)

    stages = pipe_stages if pipe_stages is not None else (split_pipe_stages(seg) if "|" in seg else [])
    if len(stages) >= 2:
        last_interp_idx = -1
        for idx in range(len(stages) - 1, 0, -1):
            st = stages[idx]
            if _MKTEMP_PIPE_INTERP_RE.search(st) and not _MKTEMP_JSON_TOOL_RE.match(st):
                last_interp_idx = idx
                break
        if last_interp_idx > 0:
            for st_idx in range(last_interp_idx):
                st = stages[st_idx]
                if "$" not in st:
                    continue
                if "<" in st:
                    for m in _MKTEMP_REDIR_IN_RE.finditer(st):
                        _mark(_matched_var(m), 6)
                rm = _MKTEMP_PIPE_READER_RE.search(st)
                if rm:
                    for m in _MKTEMP_VPATH_RE.finditer(st, rm.end()):
                        _mark(_matched_var(m), 6)

    if "$(" in seg or "`" in seg:
        for cm in _MKTEMP_CMDSUB_HEAD_RE.finditer(seg):
            delim = ")" if seg[cm.end() - 1] == "(" else "`"
            close_pos = seg.find(delim, cm.end())
            sub = seg[cm.end() : close_pos if close_pos != -1 else len(seg)]
            if "$" not in sub:
                continue
            hm = _MKTEMP_CMDSUB_HEAD_CAT_RE.match(sub)
            if hm:
                _mark(_matched_var(hm), 7)
            cat_m = _MKTEMP_CAT_KW_RE.search(sub)
            if cat_m:
                for m in _MKTEMP_VPATH_RE.finditer(sub, cat_m.end()):
                    _mark(_matched_var(m), 7)

    for m in _MKTEMP_DIRECT_RUN_RE.finditer(seg):
        _mark(_matched_var(m), 8)

    return {var: MktempVarOps(*rec) for var, rec in flags.items()}


__all__ = (
    "AWK_BINS",
    "CHAIN_BREAKERS",
    "CURL_BOOL_SHORT_FLAGS",
    "CURL_SHORT_VAL_CHARS",
    "CURL_VAL_FLAGS",
    "CommandIR",
    "ENV_ASSIGN_RE",
    "FETCH_BINS",
    "FILE_READER_BINS",
    "InterpreterInvocation",
    "MAX_MKTEMP_ALIAS_HOPS",
    "MAX_UNWRAP_DEPTH",
    "MKTEMP_ASSIGN_VAL_RE",
    "MKTEMP_VAR_ASSIGN_RE",
    "MktempVarOps",
    "NET_STREAM_BINS",
    "PIPE_OPS",
    "PWSH_FETCH_VAL_FLAGS",
    "RUNTIME_PIPE_SINKS",
    "SCRIPT_EXECUTORS",
    "SEGMENT_SEPARATORS",
    "SHELL_DECL_KEYWORDS",
    "SHELL_PIPE_SINKS",
    "SHELL_UNSET_SEG_RE",
    "SUBSHELL_BINS",
    "TAR_BINS",
    "TEMP_DIR_EXACT_RE",
    "TEMP_DIR_PATH_RE",
    "VAR_ASSIGN_RE",
    "WGET_BOOL_SHORT_FLAGS",
    "WGET_VAL_FLAGS",
    "_InterpParse",
    "_ParsedOp",
    "_exe_name",
    "_parse_command_ops",
    "_parse_interpreter_invocation",
    "decode_ansi_c_quote",
    "exe_name",
    "extract_attached_short_out",
    "extract_command_fetch_targets",
    "extract_fetch_positionals",
    "extract_fetch_url_targets",
    "extract_leading_var_ref",
    "extract_mktemp_assign_var",
    "extract_rhs_var_ref",
    "extract_subst_cmds_from_expr",
    "extract_unset_vars",
    "has_cd_relative_exec",
    "has_non_loopback_fetch_target",
    "is_mktemp_var_ref",
    "is_network_stream_fetch",
    "is_temp_dir",
    "is_temp_path",
    "match_mktemp_segment_ops",
    "mktemp_var_ref_hop",
    "norm_exec_target",
    "parse_command_ops",
    "parse_interpreter_invocation",
    "parse_xargs_command",
    "procsub_inner",
    "read_backtick",
    "read_balanced_paren",
    "rhs_mktemp_source_var",
    "split_env_s_string",
    "split_pipe_stages",
    "split_shell_chain_segments",
    "split_shell_leading_assignments",
    "split_shell_segments",
    "strip_leading_wrappers",
    "strip_leading_wrappers_with_chdir",
    "update_mktemp_vars",
)
