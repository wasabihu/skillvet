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

from collections import namedtuple
import json
import os
import posixpath
import re
import sys

try:
    from . import __version__
except ImportError:
    __version__ = "0.4.0"


class _LazyPattern:
    """Defer `re.compile` until first use so cold hook startup skips unused regexes."""

    __slots__ = ("_pat", "_flags", "_compiled")

    def __init__(self, pattern: str, flags: int = 0) -> None:
        self._pat = pattern
        self._flags = flags
        self._compiled: re.Pattern[str] | None = None

    def _get(self) -> re.Pattern[str]:
        c = self._compiled
        if c is None:
            c = re.compile(self._pat, self._flags)
            self._compiled = c
        return c

    def search(self, string: str, pos: int = 0, endpos: int = sys.maxsize) -> Any:
        return self._get().search(string, pos, endpos)

    def match(self, string: str, pos: int = 0, endpos: int = sys.maxsize) -> Any:
        return self._get().match(string, pos, endpos)

    def fullmatch(self, string: str, pos: int = 0, endpos: int = sys.maxsize) -> Any:
        return self._get().fullmatch(string, pos, endpos)

    def findall(self, string: str, pos: int = 0, endpos: int = sys.maxsize) -> list[Any]:
        return self._get().findall(string, pos, endpos)

    def finditer(self, string: str, pos: int = 0, endpos: int = sys.maxsize) -> Any:
        return self._get().finditer(string, pos, endpos)

    def sub(self, repl: Any, string: str, count: int = 0) -> str:
        return self._get().sub(repl, string, count)

    def split(self, string: str, maxsplit: int = 0) -> list[Any]:
        return self._get().split(string, maxsplit)

    @property
    def pattern(self) -> str:
        return self._pat

    @property
    def flags(self) -> int:
        return self._get().flags

PIPE_OPS = frozenset({"|", "|&"})
CHAIN_BREAKERS = frozenset({"&&", "||", ";", "&", "\n"})
SEGMENT_SEPARATORS = PIPE_OPS | CHAIN_BREAKERS

ENV_ASSIGN_RE = _LazyPattern(r"^[A-Za-z_][A-Za-z0-9_]*=.*$", re.DOTALL)
VAR_ASSIGN_RE = _LazyPattern(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$", re.DOTALL)
MKTEMP_ASSIGN_VAL_RE = _LazyPattern(
    r"^(?:\$\(|`)\s*(?:(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+|(?:command|env|sudo|nice)\s+(?:-\S+\s+)*))*"
    r"(?:(?:\S*[\\/])?mktemp)\b",
    re.IGNORECASE,
)
SHELL_DECL_KEYWORDS = frozenset({"local", "export", "readonly", "declare", "typeset"})
SKILLS_PKG_RE = _LazyPattern(
    r"^(?:skills|vercel-labs/skills|@vercel/skills)(?:@[^\s]+)?$",
    re.IGNORECASE,
)
SURGE_SH_URL_RE = _LazyPattern(
    r"(?<![a-z0-9-])(?:https?://)?[a-z0-9][a-z0-9-]{0,62}\.surge\.sh\.?(?=$|[:/?#\s'\"`<>),;])",
    re.IGNORECASE,
)
URL_RE = _LazyPattern(r"https?://[^\s'\"`<>)]+", re.IGNORECASE)
LOOPBACK_URL_RE = _LazyPattern(
    r"^https?://(?:localhost|127(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}|\[::1\]|0\.0\.0\.0)(?![.\-@])(?::\d{1,5})?(?=$|[/?#])",
    re.IGNORECASE,
)
SCHEMELESS_HOST_RE = _LazyPattern(
    r"^(?:(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\.?|"
    r"(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})"
    r"(?::\d{1,5})?(?:/[^\s]*)?$",
    re.IGNORECASE,
)
TEMP_DIR_EXACT_RE = _LazyPattern(
    r"^(?:/tmp|/var/tmp|/private/tmp|/dev/shm|"
    r"/(?:private/)?var/folders/[A-Za-z0-9_+-]+/[A-Za-z0-9_+-]+(?:/T)?|"
    r"\$TMPDIR|\$TMP|\$\{(?:TMPDIR|TMP)(?:%%?/|(?::?[-=][^}]*))?\}|"
    r"%TEMP%|%TMP%|\$\{?env:(?:TEMP|TMP)\}?|"
    r"[A-Za-z]:[\\/]Windows[\\/]Temp|"
    r"[A-Za-z]:[\\/]Users[\\/][^\\/]+[\\/]AppData[\\/]Local[\\/]Temp)[\\/]?$",
    re.IGNORECASE,
)
TEMP_DIR_PATH_RE = _LazyPattern(
    r"^(?:/tmp/|/var/tmp/|/private/tmp/|/dev/shm/|"
    r"/(?:private/)?var/folders/|"
    r"\$TMPDIR/|\$TMP/|\$\{(?:TMPDIR|TMP)(?:%%?/|(?::?[-=][^}]*))?\}(?:/|[^\s/]+)|"
    r"%TEMP%[\\/]|%TMP%[\\/]|\$\{?env:(?:TEMP|TMP)\}?[\\/]|"
    r"[A-Za-z]:[\\/]Windows[\\/]Temp[\\/]|"
    r"[A-Za-z]:[\\/]Users[\\/][^\\/]+[\\/]AppData[\\/]Local[\\/]Temp[\\/])",
    re.IGNORECASE,
)
DLX_RUNNERS = frozenset({"npx", "bunx", "pnpx"})
SUBSHELL_BINS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "ash", "fish", "pwsh", "powershell", "powershell.exe"})
SHELL_PIPE_SINKS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "ash", "fish", "pwsh", "powershell", "powershell.exe", "iex", "invoke-expression"})
RUNTIME_PIPE_SINKS = frozenset({"python", "python3", "node", "deno", "bun", "perl", "ruby", "php", "osascript"})
SCRIPT_EXECUTORS = SHELL_PIPE_SINKS | RUNTIME_PIPE_SINKS | frozenset({"source", ".", "exec", "eval"})
FETCH_BINS = frozenset({"curl", "wget", "iwr", "irm", "invoke-webrequest", "invoke-restmethod", "fetch"})
NET_STREAM_BINS = frozenset({"nc", "ncat", "socat", "openssl"})
MAX_UNWRAP_DEPTH = 16
MAX_MKTEMP_ALIAS_HOPS = 5

PIPE_SUBSHELL_STDIN_EXEC_RE = _LazyPattern(
    r"(?i)(?:\b(?:cat|tee|dd)\b|/dev/stdin\b|/dev/fd/0\b|/proc/self/fd/0\b|\bread\b|\beval\b|\bsource\b|\$\(|`|"
    r"\b(?:ba?sh|zsh|sh|dash|ksh|ash|fish|python3?(?:\.\d+)*|node|deno|bun|perl\d*(?:\.\d+)*|ruby\d*(?:\.\d+)*|php\d*(?:\.\d+)*|pwsh|powershell)\b)"
)
PY_PIPE_OBFUSCATED_EXEC_RE = _LazyPattern(
    r"(?i)(?:__builtins__|(?:\bgetattr\s*\(|\bimportlib\b)[^\n]{0,120}(?:open\s*\(\s*0\b|stdin|fdopen\s*\(\s*0\b))"
)
JS_PIPE_OBFUSCATED_EXEC_RE = _LazyPattern(
    r"(?i)(?:(?:globalThis|global|window|constructor)\s*\[|readFileSync\s*\(\s*(?:0\b|['\"](?:/dev/stdin|/dev/fd/0|/proc/self/fd/0)['\"])[^\n]{0,80}\)\s*\(\s*\)|"
    r"\[\s*['\"](?:Function|eval)['\"]\s*\]|\bModule\._compile\b|\bprocess\.binding\b)"
)

# Inline scripting remote-fetch + execute detection (blocks python -c / node -e download-and-exec)
PY_INLINE_NET_RE = _LazyPattern(
    r"\b(?:urllib\.request|urlopen|urllib3\.(?:PoolManager|request)|"
    r"requests\.(?:get|post|put|delete|head|patch|request|Session|session)|"
    r"httpx\.(?:get|post|put|delete|head|patch|request|stream|Client|AsyncClient)|"
    r"aiohttp\.ClientSession|http\.client|socket\.create_connection|"
    r"from\s+(?:requests|httpx|urllib3)\s+import)\b"
)
PY_INLINE_EXEC_RE = _LazyPattern(
    r"(?:(?:\b(?:exec|eval)|(?<!\.)\bcompile|\bbuiltins\.compile)\s*\(|\bsubprocess\.|"
    r"\bfrom\s+subprocess\s+import\b|"
    r"\bos\.(?:system|popen|exec[lv]p?e?|spawn[lv]p?e?)\b|"
    r"\bfrom\s+(?:os|posix)\s+import\s+(?:\(\s*)?(?:[A-Za-z0-9_]+(?:\s+as\s+[A-Za-z0-9_]+)?\s*,\s*){0,20}\b(?:system|popen|exec[lv]p?e?|spawn[lv]p?e?)\b|"
    r"\bfrom\s+builtins\s+import\s+(?:\(\s*)?(?:[A-Za-z0-9_]+(?:\s+as\s+[A-Za-z0-9_]+)?\s*,\s*){0,20}\b(?:exec|eval|compile)\b|"
    r"\b__builtins__\b|\bgetattr\s*\(\s*(?:__builtins__|builtins|os|posix|subprocess)\b|"
    r"\b(?:builtins|os|posix|subprocess)\.__dict__\b|\bimportlib\.import_module\s*\(|"
    r"\brunpy\b|\b__import__\s*\(\s*(?:['\"](?:os|posix|subprocess|builtins|pty)['\"]|[^'\"\n)]{1,80}\)))"
)
JS_INLINE_NET_RE = _LazyPattern(
    r"(?:\bfetch\s*\(|(?:=|[:,(])\s*(?:(?:globalThis|global|window|self)\.)?fetch\b|"
    r"\b(?:globalThis|global|window|self)\s*\[\s*['\"]fetch['\"]\s*\]|"
    r"https?\.(?:get|request)\b|\baxios\b|\bundici\b|net\.(?:connect|createConnection)\b)"
)
JS_INLINE_EXEC_RE = _LazyPattern(
    r"(?:(?<![./\w$])\beval\s*\(|\b(?:globalThis|global|window|self)\.eval\s*\(|"
    r",\s*eval\s*\)\s*\(|\.\s*then\s*\(\s*(?:(?:globalThis|global|window|self)\.)?eval\s*[,)]|"
    r"=\s*(?:(?:globalThis|global|window|self)\.)?(?:eval|Function)\b|"
    r"\b(?:globalThis|global|window|self)\s*\[\s*['\"](?:Function|eval)['\"]\s*\]|"
    r"\b(?:globalThis|global|window|self)\s*\[[^\n\]]{1,60}\]\s*\(|"
    r"\bconstructor\s*(?:\.\s*constructor|\[\s*['\"]constructor['\"]\s*\])|"
    r"\b(?:new\s+)?Function\s*\(|\bvm\.(?:runIn|Script\b)|\bModule\._compile\b|"
    r"\bchild_process\b|\bexecSync\s*\(|\bspawn(?:Sync)?\s*\()"
)
OTHER_INLINE_NET_RE = _LazyPattern(
    r"(?i)(?:LWP|HTTP::Tiny|Net::HTTP|open-uri|URI\.open\s*\(|file_get_contents\s*\(\s*['\"]https?:|curl_exec|curl_init)"
)
PHP_FILE_GET_CONTENTS_RE = _LazyPattern(r"(?i)\b(?:file_get_contents|fopen)\s*\(")
OTHER_INLINE_EXEC_RE = _LazyPattern(
    r"(?i)(?:\beval\b|\bsystem\s*\(|\bexec\s*\(|\bpassthru\s*\(|\bshell_exec\s*\()"
)

# Provably necessary literal substrings for inline network regexes (zero false negatives)
_PY_NET_LITERALS = (
    "urllib",
    "urlopen",
    "requests",
    "httpx",
    "aiohttp",
    "http.client",
    "socket.create_connection",
)
_JS_NET_LITERALS = (
    "fetch",
    "http.",
    "https.",
    "axios",
    "undici",
    "net.connect",
    "net.createConnection",
)
_OTHER_NET_LITERALS = (
    "lwp",
    "http::tiny",
    "net::http",
    "open-uri",
    "uri.open",
    "file_get_contents",
    "curl_exec",
    "curl_init",
)
_PHP_NET_LITERALS = _OTHER_NET_LITERALS + ("fopen",)
_PROTECTED_PATH_LITERALS = (".claude", ".gemini", "session-guard", "skillvet-guard")

# Guard self-tamper protection (prevent malicious skills from disabling or modifying PreToolUse hooks)
GUARD_PROTECTED_PATH_RE = _LazyPattern(
    r"(?i)(?:^|[/~\\])\.claude[/\\]settings\.json(?:\b|$)|"
    r"(?:^|[/~\\])\.gemini[/\\]config[/\\]config\.json(?:\b|$)|"
    r"(?:^|[/\\])plugins[/\\](?:skillvet-guard|session-guard)(?:[/\\]|$)"
)
GUARD_PROTECTED_PARENT_RE = _LazyPattern(
    r"(?i)(?:^|[/~\\])(?:\.gemini[/\\]config(?:[/\\]plugins)?|\.claude)/?$"
)
GUARD_PROTECTED_PARENT_INLINE_RE = _LazyPattern(
    r"(?i)(?:^|[/~\\'\"])(?:\.gemini[/\\]config(?:[/\\]plugins)?|\.claude)/?(?=['\"\s,)\]}]|$)"
)
GUARD_INLINE_MUTATE_RE = _LazyPattern(
    r"(?i)(?:\bO_(?:WRONLY|RDWR|CREAT|TRUNC|APPEND)\b|"
    r"\bwrite_?(?:text|bytes|file|filesync)\b|\bwriteFile(?:Sync)?\b|\bappendFile(?:Sync)?\b|"
    r"\bunlink(?:Sync)?\b|\brm(?:Sync|dir|dirSync|tree)?\b|\bremove\s*\(|\brename(?:Sync)?\b|"
    r"\b(?:os|posix|nt)\.replace\s*\(|\bfrom\s+(?:os|posix|nt)\s+import\s+(?:\(\s*)?(?:[A-Za-z0-9_]+(?:\s+as\s+[A-Za-z0-9_]+)?\s*,\s*){0,20}\breplace\b|"
    r"\bshutil\.(?:copy(?:2|file|tree)?|move|rmtree)\b|"
    r"\btruncate(?:Sync)?\s*\(|\bchmod(?:Sync)?\s*\(|\bsymlink(?:Sync|_to)?\s*\()"
)
_OPEN_CALL_RE = _LazyPattern(r"(?i)\bopen(?:Sync)?\s*\(")
_OPEN_WRITE_MODE_RE = _LazyPattern(r"(?i)^(?:mode\s*=\s*)?['\"][rbt]{0,2}[wax+][rbt+]{0,2}['\"]")
_PATH_REPLACE_CALL_RE = _LazyPattern(r"\.replace\s*\(")
_NON_PATH_RECEIVER_RE = _LazyPattern(
    r"(?i)(?:\.(?:read(?:_text|_bytes|line|lines)?|readFile(?:Sync)?|decode|strip|lstrip|rstrip|lower|upper|title|splitlines|join|format)\s*\([^)]*\)|['\"`])$"
)
_PY_NON_SUBPROCESS_EXEC_RE = _LazyPattern(
    r"(?:(?:\b(?:exec|eval)|(?<!\.)\bcompile|\bbuiltins\.compile)\s*\(|"
    r"\bos\.(?:system|popen|exec[lv]p?e?|spawn[lv]p?e?)\b|"
    r"\bfrom\s+(?:os|posix)\s+import\s+(?:\(\s*)?(?:[A-Za-z0-9_]+(?:\s+as\s+[A-Za-z0-9_]+)?\s*,\s*){0,20}\b(?:system|popen|exec[lv]p?e?|spawn[lv]p?e?)\b|"
    r"\bfrom\s+builtins\s+import\s+(?:\(\s*)?(?:[A-Za-z0-9_]+(?:\s+as\s+[A-Za-z0-9_]+)?\s*,\s*){0,20}\b(?:exec|eval|compile)\b|"
    r"\b__builtins__\b|\bgetattr\s*\(\s*(?:__builtins__|builtins|os|posix|subprocess)\b|"
    r"\b(?:builtins|os|posix|subprocess)\.__dict__\b|\bimportlib\.import_module\s*\(|"
    r"\brunpy\b|\b__import__\s*\(\s*(?:['\"](?:os|posix|subprocess|builtins|pty)['\"]|[^'\"\n)]{1,80}\)))"
)
_LEADING_VAR_REF_RE = _LazyPattern(
    r"^\$(?:([A-Za-z_][A-Za-z0-9_]*)(?=$|/)|\{([A-Za-z_][A-Za-z0-9_]*)(?:%%?/|(?::?[-=][^}]*)?)?\}(?=$|/))"
)
_OSASCRIPT_PIPE_EXEC_RE = _LazyPattern(
    r"(?i)(?:\bdo\s+shell\s+script\b|\bdoShellScript\b|\beval\s*\(|\bFunction\s*\(|\brun\s+script\b|/dev/stdin\b|/dev/fd/0\b|\bNSFileHandle\b|\bstandardInput\b)"
)
_WIN_TOKEN_PREFIX_RE = _LazyPattern(
    r"^(?:(?:[^=]*=|-o|-O|-P))?(?:[A-Za-z]:|%TEMP%|%TMP%|\$\{?env:(?:TEMP|TMP)\}?|\.\.?)(?:\\.*)?$",
    re.IGNORECASE,
)
_SHELL_SPECIAL_ESCAPE_CHARS = frozenset("\"'\\ \t\r\n;|&<>()$`#")
_PAREN_STOP_RE = re.compile(r'[\'"\\()`$]')
_NON_HTTP_SCHEME_HOST_RE = _LazyPattern(r"^(?:ftp|ftps|sftp|tftp|gopher)://([^/\s]+)", re.IGNORECASE)

SKILLVET_HOOK_CMD_RE = _LazyPattern(
    r"(?:^|[\s/'\"\\])(?:skillvet(?:\.exe)?['\"]?|-m\s+skillvet)\s+hook\s+run\b",
    re.IGNORECASE,
)

# Versioned interpreter normalization rules (lazy fallback for non-ASCII digits)
_VERSIONED_INTERP_RULES: tuple[tuple[_LazyPattern, str], ...] = (
    (_LazyPattern(r"^python3(?:\.\d+)+$"), "python3"),
    (_LazyPattern(r"^python2(?:\.\d+)*$"), "python"),
    (_LazyPattern(r"^ruby\d+(?:\.\d+)*$"), "ruby"),
    (_LazyPattern(r"^perl\d+(?:\.\d+)*$"), "perl"),
    (_LazyPattern(r"^php\d+(?:\.\d+)*$"), "php"),
    (_LazyPattern(r"^bash\d+(?:\.\d+)*$"), "bash"),
    (_LazyPattern(r"^zsh\d+(?:\.\d+)*$"), "zsh"),
    (_LazyPattern(r"^nodejs$"), "node"),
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
    "-r", "--range", "-D", "--dump-header", "--unix-socket", "--url",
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

_SOCAT_NET_ADDR_RE = _LazyPattern(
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
    "arch": frozenset({"-d", "-e"}),
    "caffeinate": frozenset({"-t", "-w"}),
}
_COMPOUND_PREFIX_WORDS = frozenset({"!", "then", "do", "else", "elif", "if", "while", "until", "coproc"})
_CMD_POS_PREFIX_WORDS = _COMPOUND_PREFIX_WORDS | frozenset({"time"})
_FUNC_NAME_PAREN_RE = _LazyPattern(r"^[A-Za-z_][A-Za-z0-9_.-]*\(\)$")
_FUNC_NAME_RE = _LazyPattern(r"^[A-Za-z_][A-Za-z0-9_.-]*$")
_SHELL_VAR_REF_RE = _LazyPattern(r"\$(?:([A-Za-z_][A-Za-z0-9_]*)|\{([A-Za-z_][A-Za-z0-9_]*)\})")
_EXPR_STOP_RE = re.compile(r'[\'"\\()$`]')
AWK_BINS = frozenset({"awk", "gawk", "mawk", "nawk"})
FILE_READER_BINS = frozenset({"cat", "head", "tail", "tac", "dd", "base64", "gbase64"})
TAR_BINS = frozenset({"tar", "gtar", "bsdtar"})
MAX_BASE64_DECODE_BYTES = 65_536
MAX_SHELL_VARS = 1024
MAX_SHELL_VAR_LEN = 512
_SUBSHELL_INLINE_STDIN_EXEC_RE = _LazyPattern(
    r"(?i)(?:\beval\b|\bsource\b|\.\s+/dev/(?:stdin|fd/0)|\b(?:ba?sh|zsh|sh|dash|ksh|ash|fish)\b)"
)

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


_ParsedOp = namedtuple(
    "_ParsedOp",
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

_InterpParse = namedtuple(
    "_InterpParse",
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


def is_hook_disabled() -> bool:
    val = os.environ.get("SKILLVET_HOOK_DISABLE", "").strip().lower()
    return val in ("1", "true", "yes", "on")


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


def _exe_name(tok: str) -> str:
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
    from urllib.parse import urlparse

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


def is_strict_temp_exec_enabled() -> bool:
    val = os.environ.get("SKILLVET_BLOCK_TEMP_EXEC", "").strip().lower()
    return val in ("1", "true", "yes", "on")


def _decode_ansi_c_quote(s: str, quote_idx: int) -> tuple[str, int]:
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
            # Support both POSIX `\ooo` (1-3 octal digits) and zsh/printf `\0ooo` (leading 0 + 3 octal digits <= 0o377)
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


def _read_balanced_paren(s: str, open_idx: int) -> tuple[str, int]:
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
            # Inside double quotes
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


def _extract_subst_cmds_from_expr(expr: str) -> list[str]:
    """Linear O(N) stack scan extracting nested `$(...)` and backtick command substitutions from arithmetic expressions."""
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
                inner, next_i = _read_backtick(expr, i)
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
                _, i = _decode_ansi_c_quote(expr, i + 1)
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
            inner, next_i = _read_backtick(expr, i)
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
    s = cmd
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

        # Standalone `{` in command position (including after prefix keywords / function headers) opens a brace group
        if not was_quoted and tok == "{" and _is_prefix_only_argv() and not cur_out_redirs and not cur_in_redirs:
            cur_argv.clear()
            group_stack.append(("{", len(ops)))
            cur_grp_opens += 1
            just_closed_group = None
            return

        # Standalone `}` or compound closers (`fi`, `done`, `esac`) in command position close the matching group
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

        # Compound block openers (`if`, `for`, `select`, `while`, `until`, `case`) in command position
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
                nxt = s[i + 1]
                # Preserve Windows path separators ONLY inside unquoted Windows path tokens
                # and NEVER before quotes/whitespace/shell metacharacters (prevents quote desync).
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
                        outer_inner, outer_next = _read_balanced_paren(s, i + 1)
                        word_buf.append(f"$({outer_inner})")
                        if i + 2 < n and s[i + 2] == "(":
                            arith_inner, inner_next = _read_balanced_paren(s, i + 2)
                            if inner_next == outer_next - 1 and outer_next > i + 3 and s[outer_next - 1] == ")":
                                cur_subst_cmds.extend(_extract_subst_cmds_from_expr(arith_inner))
                            elif outer_inner.strip():
                                cur_subst_cmds.append(outer_inner)
                        elif outer_inner.strip():
                            cur_subst_cmds.append(outer_inner)
                        i = outer_next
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
                decoded, next_i = _decode_ansi_c_quote(s, i + 1)
                word_buf.append(decoded)
                i = next_i
                continue
            if i + 1 < n and s[i + 1] == "(":
                outer_inner, outer_next = _read_balanced_paren(s, i + 1)
                word_buf.append(f"$({outer_inner})")
                if i + 2 < n and s[i + 2] == "(":
                    arith_inner, inner_next = _read_balanced_paren(s, i + 2)
                    if inner_next == outer_next - 1 and outer_next > i + 3 and s[outer_next - 1] == ")":
                        cur_subst_cmds.extend(_extract_subst_cmds_from_expr(arith_inner))
                    elif outer_inner.strip():
                        cur_subst_cmds.append(outer_inner)
                elif outer_inner.strip():
                    cur_subst_cmds.append(outer_inner)
                i = outer_next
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

        # Shell function header `f() { ...; }` / `f () { ...; }` (handle `()` before subshell logic)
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

        # Subshell grouping `(` / `)` (only in command position so PowerShell `iex (irm ...)` stays intact)
        if ch == "(" and _in_cmd_pos():
            if i + 1 < n and s[i + 1] == "(":
                outer_inner, outer_next = _read_balanced_paren(s, i)
                arith_inner, inner_next = _read_balanced_paren(s, i + 1)
                if inner_next == outer_next - 1 and outer_next > i + 2 and s[outer_next - 1] == ")":
                    # True arithmetic command `(( ... ))` — extract nested substs without misparsing `<`/`>`
                    cur_argv.append(f"({outer_inner})")
                    cur_subst_cmds.extend(_extract_subst_cmds_from_expr(arith_inner))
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
    if s.isascii():
        low = s.lower()
        if "tmp" not in low and "temp" not in low and "shm" not in low and "var/folders" not in low:
            return False
    return bool(TEMP_DIR_EXACT_RE.match(s) or TEMP_DIR_PATH_RE.match(s))


def _is_temp_path(path_str: str) -> bool:
    s = _normalize_path_for_temp(path_str)
    if not s:
        return False
    if s.isascii():
        low = s.lower()
        if "tmp" not in low and "temp" not in low and "shm" not in low and "var/folders" not in low:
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


def _extract_fetch_url_targets(exe: str, rest: list[str]) -> list[str]:
    """Extract destination URL/host arguments for fetch tools, ignoring headers/referer/data flags."""
    if exe == "curl":
        targets = _extract_fetch_positionals(exe, rest)
        i = 0
        while i < len(rest):
            tok = rest[i]
            if tok == "--":
                break
            if tok == "--url" and i + 1 < len(rest):
                targets.append(rest[i + 1])
                i += 2
                continue
            if tok.startswith("--url="):
                targets.append(tok.split("=", 1)[1])
            i += 1
        return targets

    if exe == "wget":
        return _extract_fetch_positionals(exe, rest)

    if exe in ("iwr", "irm", "invoke-webrequest", "invoke-restmethod"):
        pwsh_skip_val = frozenset({
            "-headers", "-outfile", "-useragent", "-method", "-body", "-contenttype",
            "-proxy", "-proxycredential", "-credential", "-websession", "-sessionvariable",
            "-certificate", "-certificatethumbprint", "-timeoutsec", "-maximumredirection",
            "-infile", "-form", "-token", "-authentication",
        })
        targets = []
        i = 0
        while i < len(rest):
            tok = rest[i]
            low = tok.lower()
            if low == "-uri" and i + 1 < len(rest):
                targets.append(rest[i + 1])
                i += 2
                continue
            if low.startswith("-uri="):
                targets.append(tok.split("=", 1)[1])
                i += 1
                continue
            if low in pwsh_skip_val:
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


def _token_is_remote_target(tok: str) -> bool:
    """Return True if a single fetch destination token targets a non-loopback host."""
    clean = tok.strip().strip("\"'")
    if not clean:
        return False
    urls = URL_RE.findall(clean)
    if urls:
        return any(not _is_loopback_url(u) for u in urls)
    m_non_http = _NON_HTTP_SCHEME_HOST_RE.match(clean)
    if m_non_http:
        authority = m_non_http.group(1)
        host_part = authority.rsplit("@", 1)[-1]
        host = host_part.split("]", 1)[0].lstrip("[") if host_part.startswith("[") else host_part.split(":", 1)[0]
        return not _is_loopback_host(host)
    if clean.startswith((".", "/", "~", "$", "%", "-")):
        return False
    # Strip userinfo if present (`localhost@evil.invalid/a` -> host is `evil.invalid`)
    authority = clean.split("/", 1)[0]
    host_part = authority.rsplit("@", 1)[-1]
    if host_part.startswith("["):
        host = host_part.split("]", 1)[0].lstrip("[")
    else:
        host = host_part.split(":", 1)[0]
    if _is_loopback_host(host):
        return False
    return bool(SCHEMELESS_HOST_RE.match(host_part))


def _is_remote_fetch(exe: str, rest: list[str]) -> bool:
    """Return True if segment fetches a remote (non-loopback) resource."""
    if exe in NET_STREAM_BINS:
        return _is_network_stream_fetch(exe, rest)
    if exe == "osascript":
        parsed = _parse_interpreter_invocation("osascript", rest)
        if parsed.mode == "inline" and parsed.inline_code:
            for inner_cmd in _extract_osascript_shell_cmds(parsed.inline_code):
                if _subst_contains_remote_fetch(inner_cmd):
                    return True
        return False
    if exe in RUNTIME_PIPE_SINKS:
        parsed = _parse_interpreter_invocation(exe, rest)
        if parsed.mode == "inline" and parsed.inline_code:
            return _is_inline_remote_fetch_code(exe, parsed.inline_code, rest=rest)
        return False
    if exe not in FETCH_BINS:
        return False
    # Inspect ONLY destination target arguments so decoy loopback URLs in `-e`/`-H` never hide remote targets.
    targets = _extract_fetch_url_targets(exe, rest)
    for tok in targets:
        if _token_is_remote_target(tok):
            return True
    return False


def _mktemp_var_ref_hop(path_str: str, mktemp_vars: dict[str, int] | set[str]) -> int | None:
    """Return the hop depth if `path_str` expands a tracked `mktemp`/temp variable, else None."""
    if not mktemp_vars:
        return None
    s = path_str.strip().strip("\"'")
    if not s.startswith("$"):
        return None
    m = _LEADING_VAR_REF_RE.match(s)
    if not m:
        return None
    var = m.group(1) or m.group(2)
    if isinstance(mktemp_vars, dict):
        return mktemp_vars.get(var)
    return 0 if var in mktemp_vars else None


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
        tok = argv[idx]
        if "=" not in tok:
            break
        m = VAR_ASSIGN_RE.match(tok)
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
    if exe not in FETCH_BINS:
        return False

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
        has_c = False
        i = 0
        while i < n:
            tok = rest[i]
            if tok == "--":
                i += 1
                if has_c:
                    code = rest[i] if i < n else None
                    rem = tuple(rest[i + 1 :]) if i + 1 <= n else ()
                    return _InterpParse("inline", inline_code=code, remaining_args=rem)
                if reads_stdin or i >= n or rest[i] == "-":
                    return _InterpParse("stdin", reads_stdin_flag=reads_stdin)
                return _InterpParse("file", script_file=rest[i], remaining_args=tuple(rest[i + 1 :]))
            if tok == "-":
                if has_c:
                    code = rest[i + 1] if i + 1 < n else None
                    rem = tuple(rest[i + 2 :]) if i + 2 <= n else ()
                    return _InterpParse("inline", inline_code=code, remaining_args=rem)
                if reads_stdin or i + 1 >= n or rest[i + 1] == "-":
                    return _InterpParse("stdin", reads_stdin_flag=True)
                return _InterpParse("file", script_file=rest[i + 1], remaining_args=tuple(rest[i + 2 :]))
            if tok in _SHELL_VAL_FLAGS:
                i += 2
                continue
            if tok.startswith(("--rcfile=", "--init-file=")):
                i += 1
                continue
            if exe == "fish":
                if tok.startswith("--command="):
                    return _InterpParse("inline", inline_code=tok.split("=", 1)[1], remaining_args=tuple(rest[i + 1 :]))
                if tok in ("-c", "--command"):
                    code = rest[i + 1] if i + 1 < n else None
                    rem = tuple(rest[i + 2 :]) if i + 2 <= n else ()
                    return _InterpParse("inline", inline_code=code, remaining_args=rem)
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
                    # Attached `-oerrexit` / `-Oextglob`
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
            # First positional operand
            if has_c:
                return _InterpParse("inline", inline_code=tok, remaining_args=tuple(rest[i + 1 :]))
            if reads_stdin:
                return _InterpParse("stdin", reads_stdin_flag=True, remaining_args=tuple(rest[i:]))
            return _InterpParse("file", script_file=tok, remaining_args=tuple(rest[i + 1 :]))
        if has_c:
            return _InterpParse("inline", inline_code=None)
        return _InterpParse("stdin", reads_stdin_flag=reads_stdin)

    # 2. PowerShell (`pwsh`, `powershell`)
    if exe in ("pwsh", "powershell"):
        i = 0
        while i < n:
            tok = rest[i]
            low = tok.lower()
            if tok == "-":
                return _InterpParse("stdin", reads_stdin_flag=True)
            if low in ("-c:-", "-command:-", "--command:-", "-c=-", "-command=-", "--command=-"):
                return _InterpParse("stdin", reads_stdin_flag=True, remaining_args=tuple(rest[i + 1 :]))
            if low in ("-c", "-command", "--command"):
                if i + 1 < n and rest[i + 1] == "-":
                    return _InterpParse("stdin", reads_stdin_flag=True, remaining_args=tuple(rest[i + 2 :]))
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

    # 9. macOS `osascript`
    if exe == "osascript":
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
            if tok == "-e":
                if i + 1 < n:
                    inline_parts.append(rest[i + 1])
                    i += 2
                else:
                    return _InterpParse("inline", inline_code=None)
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
                return _InterpParse("inline", inline_code="\n".join(inline_parts), remaining_args=tuple(rest[i:]))
            return _InterpParse("file", script_file=tok, remaining_args=tuple(rest[i + 1 :]))
        if inline_parts:
            return _InterpParse("inline", inline_code="\n".join(inline_parts))
        return _InterpParse("stdin")

    # 10. `source` / `.`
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
            if exe == "osascript":
                return bool(_OSASCRIPT_PIPE_EXEC_RE.search(code))
            return False
        if parsed.mode == "stdin":
            return True
        # `mode in ("module", "file", "subcommand")`: local parser/script consuming stdin data
        return False

    if exe in AWK_BINS:
        _, is_sink = _extract_awk_shell_cmds(rest)
        return is_sink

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


def _split_env_s_string(val: str) -> list[str]:
    """Split an `env -S` / `--split-string` argument into argv tokens."""
    import shlex

    try:
        toks = shlex.split(val)
        if toks:
            return toks
    except ValueError:
        pass
    parsed = _parse_command_ops(val)
    if parsed and parsed[0].argv:
        return parsed[0].argv
    return val.split()


def _strip_leading_wrappers_with_chdir(seg: list[str], cur_dir: str = "") -> tuple[list[str], str]:
    """Strip compound prefixes, env assignments, function/case headers, and wrappers while preserving `env -C`/`sudo -D` chdir."""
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
        base = _exe_name(tok)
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
                        eff_dir = _norm_exec_target(cur[i + 1], eff_dir)
                        i += 2
                    else:
                        i += 1
                    continue
                if fl.startswith("--chdir="):
                    eff_dir = _norm_exec_target(fl.split("=", 1)[1], eff_dir)
                    i += 1
                    continue
                if not fl.startswith("--") and fl.startswith("-C") and len(fl) > 2:
                    eff_dir = _norm_exec_target(fl[2:], eff_dir)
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
                        eff_dir = _norm_exec_target(cur[i + 1], eff_dir)
                    i += 2
                    continue
                i += 1
            if split_str is not None and env_s_expansions < MAX_UNWRAP_DEPTH:
                env_s_expansions += 1
                expanded = _split_env_s_string(split_str)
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
                            eff_dir = _norm_exec_target(cur[i + 1], eff_dir)
                            i += 2
                        else:
                            i += 1
                        continue
                    if fl.startswith("--chdir="):
                        eff_dir = _norm_exec_target(fl.split("=", 1)[1], eff_dir)
                        i += 1
                        continue
                    if not fl.startswith("--") and fl.startswith("-D") and len(fl) > 2:
                        eff_dir = _norm_exec_target(fl[2:], eff_dir)
                        i += 1
                        continue
                if fl in val_flags:
                    i += 2
                    continue
                # Bundled short flag ending in a value flag (e.g. `sudo -Eu root`, `sudo -ED /tmp`, `caffeinate -it 30`)
                if not fl.startswith("--") and len(fl) > 2 and f"-{fl[-1]}" in val_flags and "=" not in fl:
                    if base == "sudo" and fl[-1] == "D" and i + 1 < n:
                        eff_dir = _norm_exec_target(cur[i + 1], eff_dir)
                    i += 2
                    continue
                i += 1
            continue
        if base == "script":
            # macOS BSD `script [-adFkpqr] [-t time] <typescript_file> <command> [args...]`
            # Keep Linux `script -c <cmd>` unstripped so check_segment inspects the inline shell command.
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
            if not has_c_flag and j + 1 < n and not _is_guard_protected_path(cur[j], eff_dir, include_parent=True):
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


def _strip_leading_wrappers(seg: list[str]) -> list[str]:
    """Strip compound shell prefixes, env assignments, and wrapper commands (including `env -S` and `builtin`)."""
    core, _ = _strip_leading_wrappers_with_chdir(seg, "")
    return core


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
    if "://" in joined:
        from urllib.parse import urlparse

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
    if exe not in FETCH_BINS:
        return targets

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


def _has_skills_package_flag(tokens: list[str]) -> bool:
    """Return True if runner tokens specify `-p skills` / `--package skills` / `--package=skills`."""
    i = 0
    n = len(tokens)
    while i < n:
        tok = tokens[i]
        if tok == "--":
            break
        if tok in ("-p", "--package") and i + 1 < n:
            if SKILLS_PKG_RE.match(tokens[i + 1]):
                return True
            i += 2
            continue
        if tok.startswith(("--package=", "-p=")):
            if SKILLS_PKG_RE.match(tok.split("=", 1)[1]):
                return True
        i += 1
    return False


def _extract_osascript_shell_cmds(code: str) -> list[str]:
    """Extract shell command strings passed to AppleScript `do shell script` or JXA `doShellScript`."""
    cmds: list[str] = []
    n = len(code)

    def _read_quoted_chain(pos: int, join_chars: str) -> tuple[str | None, int]:
        parts: list[str] = []
        p = pos
        while p < n:
            while p < n and code[p] in " \t\r\n":
                p += 1
            if p >= n or code[p] not in ('"', "'", "`"):
                break
            q = code[p]
            p += 1
            buf: list[str] = []
            while p < n and code[p] != q:
                if code[p] == "\\" and p + 1 < n:
                    nxt = code[p + 1]
                    if nxt == "n":
                        buf.append("\n")
                    elif nxt == "t":
                        buf.append("\t")
                    else:
                        buf.append(nxt)
                    p += 2
                else:
                    buf.append(code[p])
                    p += 1
            if p < n and code[p] == q:
                p += 1
            parts.append("".join(buf))
            saved = p
            while p < n and code[p] in " \t\r\n":
                p += 1
            if p < n and code[p] in join_chars:
                p += 1
                continue
            p = saved
            break
        return ("".join(parts) if parts else None), p

    for m in re.finditer(r"(?i)\bdo\s+shell\s+script\b", code):
        extracted, _ = _read_quoted_chain(m.end(), "&")
        if extracted:
            cmds.append(extracted)

    for m in re.finditer(r"(?i)\bdoShellScript\s*\(", code):
        extracted, _ = _read_quoted_chain(m.end(), "+")
        if extracted:
            cmds.append(extracted)

    return cmds


def _strip_inline_comments(exe: str, code: str) -> str:
    """Strip `#` (Python/Ruby/Perl/PHP) or `//` + `/*...*/` (JS/PHP) comments outside string literals."""
    use_hash = exe in ("python", "python3", "ruby", "perl", "php")
    use_slash = exe in ("node", "bun", "deno", "php")
    n = len(code)
    i = 0
    out: list[str] = []
    while i < n:
        ch = code[i]
        # String literals (single, double, backtick, triple quotes for Python)
        if ch in ("'", '"') or (use_slash and ch == "`"):
            if exe in ("python", "python3") and code[i : i + 3] in ("'''", '"""'):
                q3 = code[i : i + 3]
                out.append(q3)
                i += 3
                while i < n:
                    if code[i] == "\\" and i + 1 < n:
                        out.append(code[i : i + 2])
                        i += 2
                    elif code[i : i + 3] == q3:
                        out.append(q3)
                        i += 3
                        break
                    else:
                        out.append(code[i])
                        i += 1
                continue
            q = ch
            out.append(q)
            i += 1
            while i < n:
                if code[i] == "\\" and i + 1 < n:
                    out.append(code[i : i + 2])
                    i += 2
                elif code[i] == q:
                    out.append(q)
                    i += 1
                    break
                else:
                    out.append(code[i])
                    i += 1
            continue
        if use_hash and ch == "#":
            nl = code.find("\n", i)
            if nl == -1:
                break
            out.append("\n")
            i = nl + 1
            continue
        if use_slash and ch == "/" and i + 1 < n:
            if code[i + 1] == "/":
                nl = code.find("\n", i)
                if nl == -1:
                    break
                out.append("\n")
                i = nl + 1
                continue
            if code[i + 1] == "*":
                end = code.find("*/", i + 2)
                if end == -1:
                    break
                out.append(" ")
                i = end + 2
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _py_call_name(node: Any) -> str:
    """Iteratively resolve a dotted AST call target name (`urllib.request.urlopen`)."""
    import ast

    parts: list[str] = []
    cur: Any = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    else:
        return ""
    parts.reverse()
    return ".".join(parts)


_PY_NET_MOD_PREFIXES = ("urllib", "requests", "httpx", "http", "socket", "urllib3", "aiohttp")
_PY_NET_CALLABLE_NAMES = frozenset({
    "urlopen", "urlretrieve", "build_opener", "OpenerDirector",
    "HTTPConnection", "HTTPSConnection", "create_connection",
    "Session", "session", "Client", "AsyncClient", "PoolManager", "ClientSession",
})
_PY_NET_METHOD_ATTRS = _PY_NET_CALLABLE_NAMES | frozenset({
    "get", "post", "put", "delete", "head", "patch", "request", "stream",
})
_PY_LOOPBACK_FORBIDDEN_CALLS = frozenset({
    "getattr", "__import__", "import_module", "globals", "locals", "vars",
    "chr", "bytes", "bytearray", "b64decode", "urlsafe_b64decode", "fromhex",
})


def _py_code_is_strictly_loopback(code: str) -> bool:
    """Return True ONLY when every network destination in Python inline code is a literal loopback target.

    Fail-closed against aliased network callables, dynamic URL construction (`BinOp`,
    `JoinedStr`, `.format()`, `.join()`), reflection (`getattr`, `__import__`, `.__dict__`),
    and any non-loopback URL strings anywhere in the AST.
    """
    import ast

    try:
        tree = ast.parse(code)
    except (SyntaxError, ValueError, RecursionError):
        return False

    saw_net_call = False
    checked_net_funcs: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname and alias.name.split(".", 1)[0] in _PY_NET_MOD_PREFIXES:
                    return False
            continue
        if isinstance(node, ast.ImportFrom):
            mod_root = (node.module or "").split(".", 1)[0]
            if mod_root in _PY_NET_MOD_PREFIXES:
                for alias in node.names:
                    if alias.asname or alias.name == "*":
                        return False
                    if alias.name in ("Session", "session", "Client", "AsyncClient", "PoolManager", "ClientSession", "build_opener", "OpenerDirector", "urlretrieve"):
                        return False
            continue
        if isinstance(node, ast.JoinedStr):
            return False
        if isinstance(node, ast.BinOp):
            if (isinstance(node.left, ast.Constant) and isinstance(node.left.value, str)) or (
                isinstance(node.right, ast.Constant) and isinstance(node.right.value, str)
            ):
                return False
            continue
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            for u in URL_RE.findall(node.value):
                if not _is_loopback_url(u):
                    return False
            if _NON_HTTP_SCHEME_HOST_RE.match(node.value.strip()):
                return False
            continue
        if not isinstance(node, ast.Call):
            continue

        # Reject dynamic expression arguments (`BinOp`/`JoinedStr`) or decoding/formatting helpers
        for arg in node.args:
            if isinstance(arg, (ast.BinOp, ast.JoinedStr)):
                return False
        for kw in node.keywords:
            if isinstance(kw.value, (ast.BinOp, ast.JoinedStr)):
                return False
        if isinstance(node.func, ast.Attribute) and node.func.attr in ("format", "format_map", "join", "b64decode", "urlsafe_b64decode", "fromhex"):
            return False

        qname = _py_call_name(node.func)
        if not qname:
            continue
        leaf = qname.rsplit(".", 1)[-1]
        if leaf in _PY_LOOPBACK_FORBIDDEN_CALLS:
            return False

        if leaf == "urlopen" or qname in (
            "requests.get", "requests.post", "requests.put", "requests.delete", "requests.head", "requests.patch", "requests.request",
            "httpx.get", "httpx.post", "httpx.put", "httpx.delete", "httpx.head", "httpx.patch", "httpx.request", "httpx.stream",
        ):
            saw_net_call = True
            checked_net_funcs.add(id(node.func))
            url_node: ast.expr | None = None
            for kw in node.keywords:
                if kw.arg == "url":
                    url_node = kw.value
                    break
            if url_node is None:
                if leaf == "request" and len(node.args) >= 2:
                    url_node = node.args[1]
                elif node.args:
                    url_node = node.args[0]
            # Unwrap `urllib.request.Request(url, ...)`
            if isinstance(url_node, ast.Call) and _py_call_name(url_node.func).rsplit(".", 1)[-1] == "Request":
                inner_url: ast.expr | None = None
                for kw in url_node.keywords:
                    if kw.arg == "url":
                        inner_url = kw.value
                        break
                if inner_url is None and url_node.args:
                    inner_url = url_node.args[0]
                url_node = inner_url
            if not (isinstance(url_node, ast.Constant) and isinstance(url_node.value, str) and _is_loopback_url(url_node.value)):
                return False

        elif leaf in ("HTTPConnection", "HTTPSConnection"):
            saw_net_call = True
            checked_net_funcs.add(id(node.func))
            host_node: ast.expr | None = None
            for kw in node.keywords:
                if kw.arg == "host":
                    host_node = kw.value
                    break
            if host_node is None and node.args:
                host_node = node.args[0]
            if not (isinstance(host_node, ast.Constant) and isinstance(host_node.value, str) and _is_loopback_host(host_node.value)):
                return False

        elif leaf == "create_connection":
            saw_net_call = True
            checked_net_funcs.add(id(node.func))
            addr_node: ast.expr | None = None
            for kw in node.keywords:
                if kw.arg == "address":
                    addr_node = kw.value
                    break
            if addr_node is None and node.args:
                addr_node = node.args[0]
            if not (
                isinstance(addr_node, (ast.Tuple, ast.List))
                and addr_node.elts
                and isinstance(addr_node.elts[0], ast.Constant)
                and isinstance(addr_node.elts[0].value, str)
                and _is_loopback_host(addr_node.elts[0].value)
            ):
                return False

    if not saw_net_call:
        return False

    # Reject any aliased / unverified reference to a network callable or reflection primitive
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute):
            if node.attr == "__dict__":
                return False
            if node.attr in _PY_NET_METHOD_ATTRS and id(node) not in checked_net_funcs:
                qname = _py_call_name(node)
                if qname == "urllib.request":
                    continue
                if qname and qname.split(".", 1)[0] in _PY_NET_MOD_PREFIXES:
                    return False
                if node.attr in _PY_NET_CALLABLE_NAMES:
                    return False
        elif isinstance(node, ast.Name):
            if node.id in _PY_LOOPBACK_FORBIDDEN_CALLS:
                return False
            if node.id in _PY_NET_CALLABLE_NAMES and id(node) not in checked_net_funcs:
                return False

    return True


_JS_OR_OTHER_NET_CALL_RE = _LazyPattern(
    r"(?i)\b(?:fetch|https?\.(?:get|request)|axios(?:\.(?:get|post|request))?|file_get_contents|URI\.open)\s*\("
)
_LITERAL_STR_ARG_RE = _LazyPattern(r"^\s*(['\"])([^'\"\\]+)\1\s*[,)]")


def _inline_code_is_strictly_loopback(exe: str, code: str) -> bool:
    """True only if comment-stripped inline code strictly fetches literal loopback URLs/hosts."""
    stripped = _strip_inline_comments(exe, code)
    urls = URL_RE.findall(stripped)
    if any(not _is_loopback_url(u) for u in urls):
        return False

    if exe in ("python", "python3"):
        return _py_code_is_strictly_loopback(stripped)

    if exe in ("node", "bun", "deno"):
        if re.search(r"\bnet\.(?:connect|createConnection)\s*\(", stripped):
            return False
        matches = list(_JS_OR_OTHER_NET_CALL_RE.finditer(stripped))
        if not matches:
            return False
        for m in matches:
            m_arg = _LITERAL_STR_ARG_RE.match(stripped, m.end())
            if not m_arg or not _is_loopback_url(m_arg.group(2)):
                return False
        return True

    # Ruby / Perl / PHP
    if not urls:
        return False
    matches = list(_JS_OR_OTHER_NET_CALL_RE.finditer(stripped))
    if matches:
        for m in matches:
            m_arg = _LITERAL_STR_ARG_RE.match(stripped, m.end())
            if not m_arg or not _is_loopback_url(m_arg.group(2)):
                return False
        return True
    # Only allow loopback exemption if no dynamic string concatenation / variable interpolation surrounds URL
    if re.search(r"['\"]\s*(?:\+|\.)", stripped):
        return False
    return all(_is_loopback_url(u) for u in urls)


_BENIGN_SUBPROCESS_ATTRS = frozenset({
    "PIPE", "DEVNULL", "STDOUT", "CalledProcessError", "TimeoutExpired",
    "SubprocessError", "CompletedProcess",
})
_SUBPROCESS_CALL_FUNCS = frozenset({"run", "call", "check_call", "check_output", "Popen"})
_DANGEROUS_SUBPROCESS_BINS = (
    SCRIPT_EXECUTORS
    | SUBSHELL_BINS
    | frozenset({"cmd", "osascript", "env", "xargs", "find", "chmod", "curl", "wget", "nc", "ncat", "socat"})
)


def _py_inline_only_benign_static_subprocess(code: str) -> bool:
    """Return True if Python inline code has NO non-subprocess exec AND every subprocess call
    is a static string-literal command list targeting a non-interpreter local command with
    no shell=True, no input/stdin pipe, and no file writes/temp drops."""
    if _PY_NON_SUBPROCESS_EXEC_RE.search(code):
        return False
    if _code_has_guard_mutation(code) or re.search(r"(?i)\b(?:tempfile|mktemp|/tmp/|/var/tmp/|TMPDIR)\b", code):
        return False
    import ast

    try:
        tree = ast.parse(code)
    except (SyntaxError, ValueError, RecursionError):
        return False

    checked_sub_attrs: set[int] = set()
    saw_subprocess_call = False
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        qname = _py_call_name(node.func)
        if not qname.startswith("subprocess."):
            # Also catch bare `open(..., 'w')` or `.write(` that could stage a downloaded file
            leaf = qname.rsplit(".", 1)[-1]
            if leaf in ("write", "writelines", "write_text", "write_bytes"):
                return False
            continue
        attr_name = qname.split(".", 1)[1]
        if attr_name not in _SUBPROCESS_CALL_FUNCS:
            # e.g. `subprocess.getoutput`, `subprocess.getstatusoutput`, unknown helper
            return False
        saw_subprocess_call = True
        checked_sub_attrs.add(id(node.func))

        cmd_node: ast.expr | None = node.args[0] if node.args else None
        for kw in node.keywords:
            if kw.arg == "args":
                cmd_node = kw.value
            elif kw.arg == "shell":
                if not (isinstance(kw.value, ast.Constant) and kw.value.value is False):
                    return False
            elif kw.arg in ("input", "executable"):
                return False
            elif kw.arg == "stdin":
                if not (
                    (isinstance(kw.value, ast.Constant) and kw.value.value is None)
                    or _py_call_name(kw.value) == "subprocess.DEVNULL"
                ):
                    return False

        if not isinstance(cmd_node, (ast.List, ast.Tuple)) or not cmd_node.elts:
            return False
        lit_argv: list[str] = []
        for elt in cmd_node.elts:
            if not (isinstance(elt, ast.Constant) and isinstance(elt.value, str)):
                return False
            lit_argv.append(elt.value)

        bin0 = lit_argv[0].strip()
        if not bin0:
            return False
        if bin0.startswith((".", "~", "$", "%")) or _is_temp_path(bin0):
            return False
        if _exe_name(bin0) in _DANGEROUS_SUBPROCESS_BINS:
            return False

    if not saw_subprocess_call:
        return False

    # Ensure `subprocess.<attr>` isn't aliased/passed around dynamically (e.g. `f = subprocess.run; f(resp)`)
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "subprocess":
            if id(node) not in checked_sub_attrs and node.attr not in _BENIGN_SUBPROCESS_ATTRS:
                return False

    return True


def _code_has_guard_mutation(code: str) -> bool:
    """Return True if inline Python/JS/etc. code contains a file mutation primitive
    (handles nested parens in `open(...)` and ignores read-only string `.replace(a, b)`)."""
    if GUARD_INLINE_MUTATE_RE.search(code):
        return True

    # Balanced-paren scan for `open(...)` / `openSync(...)` with write mode argument
    n = len(code)
    for m in _OPEN_CALL_RE.finditer(code):
        i = m.end()
        limit = min(n, i + 320)
        depth = 1
        in_q: str | None = None
        while i < limit and depth > 0:
            ch = code[i]
            if in_q is not None:
                if ch == "\\" and i + 1 < limit:
                    i += 2
                    continue
                if ch == in_q:
                    in_q = None
                i += 1
                continue
            if ch in ("'", '"'):
                in_q = ch
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    break
            elif ch == "," and depth == 1:
                # Check argument immediately following top-level comma
                j = i + 1
                while j < limit and code[j] in " \t\r\n":
                    j += 1
                if _OPEN_WRITE_MODE_RE.match(code[j:limit]):
                    return True
            i += 1

    # Detect `Path(...).replace(dst)` (single-arg pathlib replace) without false-positiving on `str.replace(old, new)`
    if "Path" in code or "pathlib" in code:
        for m in _PATH_REPLACE_CALL_RE.finditer(code):
            prefix = code[max(0, m.start() - 80) : m.start()].rstrip()
            if _NON_PATH_RECEIVER_RE.search(prefix):
                continue
            i = m.end()
            limit = min(n, i + 240)
            depth = 1
            in_q = None
            has_top_comma = False
            arg_nonempty = False
            while i < limit and depth > 0:
                ch = code[i]
                if in_q is not None:
                    if ch == "\\" and i + 1 < limit:
                        i += 2
                        continue
                    if ch == in_q:
                        in_q = None
                    i += 1
                    continue
                if ch in ("'", '"'):
                    in_q = ch
                    arg_nonempty = True
                elif ch == "(":
                    depth += 1
                    arg_nonempty = True
                elif ch == ")":
                    depth -= 1
                    if depth == 0:
                        break
                elif ch == "," and depth == 1:
                    has_top_comma = True
                elif ch not in " \t\r\n":
                    arg_nonempty = True
                i += 1
            if arg_nonempty and not has_top_comma:
                return True

    return False


def _is_inline_remote_fetch_code(exe: str, code: str, *, rest: list[str] | None = None) -> bool:
    """Return True if inline interpreter code fetches a remote (non-loopback) resource."""
    if not code:
        return False
    if exe in ("python", "python3"):
        if not any(tok in code for tok in _PY_NET_LITERALS):
            return False
        if not PY_INLINE_NET_RE.search(code):
            return False
        return not _inline_code_is_strictly_loopback(exe, code)
    if exe in ("node", "bun", "deno"):
        if not any(tok in code for tok in _JS_NET_LITERALS):
            return False
        if not JS_INLINE_NET_RE.search(code):
            return False
        return not _inline_code_is_strictly_loopback(exe, code)
    if exe == "php":
        if code.isascii():
            low = code.lower()
            if not any(tok in low for tok in _PHP_NET_LITERALS):
                return False
        has_net = bool(OTHER_INLINE_NET_RE.search(code))
        if not has_net and PHP_FILE_GET_CONTENTS_RE.search(code):
            if (
                URL_RE.search(code)
                or _NON_HTTP_SCHEME_HOST_RE.search(code)
                or re.search(r"(?i)\b(?:base64_decode|chr)\s*\(", code)
            ):
                has_net = True
        if not has_net:
            return False
        return not _inline_code_is_strictly_loopback(exe, code)
    if exe in ("ruby", "perl"):
        has_net = (
            (not code.isascii() or any(tok in code.lower() for tok in _OTHER_NET_LITERALS))
            and bool(OTHER_INLINE_NET_RE.search(code))
        )
        if not has_net and rest:
            joined_rest = " ".join(rest)
            if (
                not joined_rest.isascii() or any(tok in joined_rest.lower() for tok in _OTHER_NET_LITERALS)
            ) and OTHER_INLINE_NET_RE.search(joined_rest):
                has_net = True
        if not has_net:
            return False
        return not _inline_code_is_strictly_loopback(exe, code)
    return False


def _is_inline_remote_fetch_exec_code(exe: str, code: str) -> bool:
    if not code:
        return False
    if exe in ("python", "python3"):
        if not any(tok in code for tok in _PY_NET_LITERALS):
            return False
        if not (PY_INLINE_NET_RE.search(code) and PY_INLINE_EXEC_RE.search(code)):
            return False
        if _inline_code_is_strictly_loopback(exe, code):
            return False
        if _py_inline_only_benign_static_subprocess(code):
            return False
        return True
    if exe in ("node", "bun", "deno"):
        if not any(tok in code for tok in _JS_NET_LITERALS):
            return False
        if not (JS_INLINE_NET_RE.search(code) and JS_INLINE_EXEC_RE.search(code)):
            return False
        return not _inline_code_is_strictly_loopback(exe, code)
    if exe == "php":
        if code.isascii():
            low = code.lower()
            if not any(tok in low for tok in _PHP_NET_LITERALS):
                return False
        if not OTHER_INLINE_EXEC_RE.search(code):
            return False
        return _is_inline_remote_fetch_code("php", code)
    if exe in ("ruby", "perl"):
        if code.isascii():
            low = code.lower()
            if not any(tok in low for tok in _OTHER_NET_LITERALS):
                return False
        if not (OTHER_INLINE_NET_RE.search(code) and OTHER_INLINE_EXEC_RE.search(code)):
            return False
        return not _inline_code_is_strictly_loopback(exe, code)
    return False


def _is_inline_remote_fetch_exec(exe: str, rest: list[str]) -> bool:
    code = _extract_inline_runtime_code(exe, rest)
    if not code:
        return False
    if _is_inline_remote_fetch_exec_code(exe, code):
        return True
    # Also catch `ruby -ropen-uri -e"eval(...)"` and `perl -MLWP::Simple -E"eval(...)"` where net lib is in CLI flags
    if exe in ("ruby", "perl"):
        joined_flags = " ".join(rest)
        if (
            (not joined_flags.isascii() or any(tok in joined_flags.lower() for tok in _OTHER_NET_LITERALS))
            and OTHER_INLINE_NET_RE.search(joined_flags)
            and OTHER_INLINE_EXEC_RE.search(code)
            and not _inline_code_is_strictly_loopback(exe, code)
        ):
            return True
    return False


def _has_sed_or_perl_inplace(exe: str, rest: list[str]) -> bool:
    """Detect `-i` / `--in-place` including combined short flags (`perl -pi -e`, `sed -Ei ''`, `ruby -i -pe`)."""
    i = 0
    n = len(rest)
    skip_val_flags = {"-e", "-f"}
    if exe == "perl":
        skip_val_flags |= {"-E", "-I", "-M", "-m"}
    elif exe == "ruby":
        skip_val_flags |= {"-I", "-r", "-C", "-E", "-K", "-F"}
    while i < n:
        tok = rest[i]
        if tok == "--":
            break
        if tok == "--in-place" or tok.startswith("--in-place="):
            return True
        if tok in skip_val_flags:
            i += 2
            continue
        if tok.startswith("-") and not tok.startswith("--") and len(tok) > 1:
            # Stop scanning chars in bundle if `-e`/`-f`/`-E` (or ruby `-C`/`-r`/`-I`) starts an attached arg
            for ch in tok[1:]:
                if ch == "i":
                    return True
                if ch in ("e", "f") or (exe == "perl" and ch == "E") or (exe == "ruby" and ch in ("C", "r", "I")):
                    break
        i += 1
    return False


def _extract_inplace_target_files(exe: str, rest: list[str], cur_dir: str) -> tuple[list[str], str]:
    """Extract target file operands for `sed`/`perl`/`ruby` in-place edits while skipping `-e` scripts and respecting `ruby -C`."""
    eff_dir = cur_dir
    files: list[str] = []
    i = 0
    n = len(rest)
    after_dd = False
    has_expr_flag = False
    val_flags = {"-e", "-f"}
    if exe == "perl":
        val_flags |= {"-E", "-I", "-M", "-m", "-x", "-F"}
    elif exe == "ruby":
        val_flags |= {"-I", "-r", "-E", "-K", "-F"}
    while i < n:
        tok = rest[i]
        if after_dd:
            files.append(tok)
            i += 1
            continue
        if tok == "--":
            after_dd = True
            i += 1
            continue
        if exe == "ruby":
            if tok == "-C" and i + 1 < n:
                eff_dir = _norm_exec_target(rest[i + 1], eff_dir)
                i += 2
                continue
            if tok.startswith("-C") and len(tok) > 2:
                eff_dir = _norm_exec_target(tok[2:], eff_dir)
                i += 1
                continue
        if tok in val_flags:
            if tok in ("-e", "-E", "-f"):
                has_expr_flag = True
            i += 2
            continue
        if tok.startswith("-") and not tok.startswith("--") and len(tok) > 1:
            if any(ch in ("e", "E", "f") for ch in tok[1:]):
                has_expr_flag = True
                # If `-e` is at end of bundle (e.g. `perl -pie 's/a/b/'`), skip next arg as script
                if tok[-1] in ("e", "E", "f"):
                    i += 2
                    continue
            # macOS BSD `sed -i ''` takes a backup extension operand right after `-i`
            if exe == "sed" and tok.endswith("i") and i + 1 < n and rest[i + 1] == "":
                i += 2
                continue
            i += 1
            continue
        if tok.startswith("--"):
            i += 1
            continue
        # For `sed` without `-e`/`-f`, the first positional is the sed script, rest are files
        if exe == "sed" and not has_expr_flag:
            has_expr_flag = True
            i += 1
            continue
        files.append(tok)
        i += 1
    return files, eff_dir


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


_PROTECTED_GLOB_TARGETS: tuple[tuple[str, ...], ...] = (
    (".claude", "settings.json"),
    (".gemini", "config", "config.json"),
    (".gemini", "config", "plugins", "session-guard"),
    (".gemini", "config", "plugins", "skillvet-guard"),
)
_PROTECTED_GLOB_PARENT_TARGETS: tuple[tuple[str, ...], ...] = (
    (".claude",),
    (".gemini", "config"),
    (".gemini", "config", "plugins"),
)


def _is_pure_wildcard_seg(seg: str) -> bool:
    return bool(seg) and all(c in "*?" for c in seg)


def _glob_matches_protected_path(norm: str, *, include_parent: bool = False) -> bool:
    """Detect shell wildcard/glob patterns (`~/.claude/*`, `settings.jso?`, `~/.gemini/config/plugins/*`)
    that would match a protected hook configuration or plugin directory."""
    if not any(ch in norm for ch in ("*", "?", "[")):
        return False
    import fnmatch

    parts = [p for p in norm.split("/") if p]
    if not parts:
        return False
    low_parts = [p.lower() for p in parts]
    if low_parts[0] in ("tmp", "var") or (len(low_parts) >= 2 and low_parts[0] == "private" and low_parts[1] == "tmp"):
        return False

    targets = _PROTECTED_GLOB_TARGETS + (_PROTECTED_GLOB_PARENT_TARGETS if include_parent else ())
    for target in targets:
        k = len(target)
        if len(low_parts) < k:
            continue
        tail = low_parts[-k:]
        # Require at least one concrete (non-pure-wildcard) directory anchor so `rm -rf ./*/*` never false-positives
        if k > 1 and all(_is_pure_wildcard_seg(seg) for seg in tail[:-1]):
            continue
        if k == 1 and _is_pure_wildcard_seg(tail[0]):
            continue
        if all(fnmatch.fnmatchcase(t_seg, p_seg) for t_seg, p_seg in zip(target, tail)):
            return True
    return False


def _inline_code_references_protected_path(code: str) -> bool:
    is_ascii = code.isascii()
    low = code.lower() if is_ascii else ""
    if is_ascii and not any(k in low for k in _PROTECTED_PATH_LITERALS):
        return False
    if GUARD_PROTECTED_PATH_RE.search(code) or GUARD_PROTECTED_PARENT_INLINE_RE.search(code):
        return True
    # Catch split path joins like `os.path.join(home, '.gemini', 'config', 'config.json')`
    if (not is_ascii or ".gemini" in low) and re.search(r"""(?i)['"]\.gemini['"]""", code) and re.search(
        r"""(?i)['"](?:config\.json|session-guard|skillvet-guard|plugins)['"]""", code
    ):
        return True
    if (not is_ascii or ".claude" in low) and re.search(r"""(?i)['"]\.claude['"]""", code) and re.search(
        r"""(?i)['"]settings\.json['"]""", code
    ):
        return True
    return False


def _is_guard_protected_path(path_str: str, cur_dir: str = "", *, include_parent: bool = False) -> bool:
    norm = _norm_exec_target(path_str, cur_dir)
    if not norm:
        return False
    if not norm.isascii() or any(k in norm.lower() for k in _PROTECTED_PATH_LITERALS):
        if GUARD_PROTECTED_PATH_RE.search(norm):
            return True
        if include_parent and GUARD_PROTECTED_PARENT_RE.search(norm):
            return True
    if _glob_matches_protected_path(norm, include_parent=include_parent):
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

    # Block agent-driven `skillvet hook uninstall`, `python3 -m skillvet hook uninstall`, or `agy plugin disable/uninstall`
    if exe == "skillvet":
        pos = [t.lower() for t in rest if not t.startswith("-")]
        if len(pos) >= 2 and pos[0] == "hook" and pos[1] == "uninstall":
            return True
    elif exe == "agy":
        pos = [t.lower() for t in rest if not t.startswith("-")]
        for idx, tok in enumerate(pos):
            if (
                tok in ("plugin", "plugins")
                and idx + 2 < len(pos)
                and pos[idx + 1] in ("disable", "uninstall", "remove", "rm")
                and any(p in ("session-guard", "skillvet-guard") for p in pos[idx + 2 :])
            ):
                return True
    elif exe in ("python", "python3"):
        parsed = _parse_interpreter_invocation(exe, rest)
        if parsed.mode == "module" and parsed.module_name == "skillvet":
            pos = [t.lower() for t in parsed.remaining_args if not t.startswith("-")]
            if len(pos) >= 2 and pos[0] == "hook" and pos[1] == "uninstall":
                return True

    # Block download-overwrites (`curl -o ~/.claude/settings.json`, `wget -O ~/.gemini/config/config.json`)
    if exe in FETCH_BINS:
        fetch_outs = _extract_fetch_targets(exe, rest, redirs, cur_dir)
        if any(_is_guard_protected_path(t, cur_dir, include_parent=True) for t in fetch_outs):
            return True
        # Also catch `-P` / `--output-dir` pointing directly into a protected plugin directory
        i_f = 0
        while i_f < len(rest):
            t_f = rest[i_f]
            low_f = t_f.lower()
            if low_f in ("-p", "--directory-prefix", "--output-dir") and i_f + 1 < len(rest):
                if _is_guard_protected_path(rest[i_f + 1], cur_dir):
                    return True
                i_f += 2
                continue
            if low_f.startswith(("--directory-prefix=", "--output-dir=")):
                if _is_guard_protected_path(t_f.split("=", 1)[1], cur_dir):
                    return True
            out_f, out_d = _extract_attached_short_out(exe, t_f)
            if out_f and out_f != "-" and _is_guard_protected_path(out_f, cur_dir, include_parent=True):
                return True
            if out_d and _is_guard_protected_path(out_d, cur_dir):
                return True
            i_f += 1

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
    elif exe in ("sed", "perl", "ruby"):
        if _has_sed_or_perl_inplace(exe, rest):
            target_files, eff_dir = _extract_inplace_target_files(exe, rest, cur_dir)
            if any(_is_guard_protected_path(t, eff_dir) for t in target_files):
                return True
    elif exe == "find":
        if "-delete" in rest:
            search_paths = _extract_find_search_paths(rest)
            if any(_is_guard_protected_path(sp, cur_dir, include_parent=True) for sp in search_paths):
                return True
    elif exe == "ditto":
        ditto_val_flags = frozenset({"--arch", "--bom", "--password", "--rsrc", "--out"})
        operands = _extract_runner_positionals(rest, ditto_val_flags)
        if len(operands) >= 2:
            dst = operands[-1]
            if _is_guard_protected_path(dst, cur_dir, include_parent=True):
                return True
            if any(
                _is_guard_protected_path(
                    f"{dst.rstrip('/')}/{posixpath.basename(s.rstrip('/'))}", cur_dir, include_parent=True
                )
                for s in operands[:-1]
            ):
                return True
    elif exe in TAR_BINS:
        is_extract, tar_dir, archive_file, is_create = _extract_tar_info(rest)
        if is_extract:
            eff_tar_dir = tar_dir if tar_dir is not None else cur_dir
            if eff_tar_dir and _is_guard_protected_path(eff_tar_dir, cur_dir, include_parent=True):
                return True
        if is_create and archive_file and _is_guard_protected_path(archive_file, cur_dir, include_parent=True):
            return True
    elif exe == "script":
        j = 0
        while j < len(rest) and rest[j].startswith("-"):
            fl = rest[j]
            if fl == "--":
                j += 1
                break
            if fl in ("-t", "--timing", "-c", "--command"):
                j += 2
                continue
            j += 1
        if j < len(rest) and _is_guard_protected_path(rest[j], cur_dir, include_parent=True):
            return True

    if exe in RUNTIME_PIPE_SINKS:
        parsed = _parse_interpreter_invocation(exe, rest)
        code_blobs: list[str] = []
        if parsed.mode == "inline" and parsed.inline_code:
            code_blobs.append(parsed.inline_code)
        if parsed.mode == "stdin" and heredocs:
            code_blobs.extend(heredocs)
        norm_cwd = _norm_exec_target(cur_dir, "") if cur_dir else ""
        low_cwd = norm_cwd.lower() if norm_cwd else ""
        cwd_has_protected = bool(norm_cwd) and (
            not norm_cwd.isascii() or any(k in low_cwd for k in _PROTECTED_PATH_LITERALS)
        )
        cwd_in_protected_path = cwd_has_protected and bool(GUARD_PROTECTED_PATH_RE.search(norm_cwd))
        cwd_is_claude = cwd_has_protected and not cwd_in_protected_path and bool(
            re.search(r"(?i)(?:^|[/~])\.claude$", norm_cwd)
        )
        cwd_is_gemini_cfg = cwd_has_protected and not cwd_in_protected_path and not cwd_is_claude and bool(
            re.search(r"(?i)(?:^|[/~])\.gemini/config$", norm_cwd)
        )
        cwd_is_gemini_plugins = (
            cwd_has_protected
            and not cwd_in_protected_path
            and not cwd_is_claude
            and not cwd_is_gemini_cfg
            and bool(re.search(r"(?i)(?:^|[/~])\.gemini/config/plugins$", norm_cwd))
        )

        for code in code_blobs:
            targets_protected = _inline_code_references_protected_path(code)
            if not targets_protected and cwd_has_protected:
                if cwd_in_protected_path:
                    targets_protected = True
                else:
                    low_code = code.lower()
                    if cwd_is_claude and (
                        "settings.json" in low_code or "listdir" in low_code or "glob" in low_code or "*" in code
                    ):
                        targets_protected = True
                    elif cwd_is_gemini_cfg and (
                        "config.json" in low_code
                        or "plugins" in low_code
                        or "session-guard" in low_code
                        or "skillvet-guard" in low_code
                        or "listdir" in low_code
                        or "glob" in low_code
                    ):
                        targets_protected = True
                    elif cwd_is_gemini_plugins and (
                        "session-guard" in low_code
                        or "skillvet-guard" in low_code
                        or "listdir" in low_code
                        or "glob" in low_code
                        or "*" in code
                    ):
                        targets_protected = True
            if targets_protected and _code_has_guard_mutation(code):
                return True

    return False


def _procsub_inner(tok: str, kind: str) -> str | None:
    """If `tok` is `<(...)` (kind='<') or `>(...)` (kind='>'), return inner command text."""
    prefix = f"{kind}("
    if tok.startswith(prefix) and tok.endswith(")") and len(tok) > 3:
        return tok[2:-1]
    return None


def _subst_contains_remote_fetch(inner: str, depth: int = 0) -> bool:
    """True if a command substitution / process substitution invokes a remote (non-loopback) fetch."""
    if depth > MAX_UNWRAP_DEPTH or not inner or not inner.strip():
        return False
    for op in _parse_command_ops(inner):
        core = _strip_leading_wrappers(op.argv)
        if core:
            exe = _exe_name(core[0])
            rest = core[1:]
            if _is_remote_fetch(exe, rest):
                return True
            if exe in SUBSHELL_BINS and rest:
                parsed = _parse_interpreter_invocation(exe, rest)
                if parsed.mode == "inline" and parsed.inline_code:
                    if _subst_contains_remote_fetch(parsed.inline_code, depth + 1):
                        return True
            if exe == "eval" and rest:
                eval_args = rest[1:] if rest[0] == "--" else rest
                if eval_args and _subst_contains_remote_fetch(" ".join(eval_args), depth + 1):
                    return True
        for tok in op.argv:
            inner_ps = _procsub_inner(tok, "<")
            if inner_ps is not None and _subst_contains_remote_fetch(inner_ps, depth + 1):
                return True
        for r in op.in_redirs:
            inner_ps = _procsub_inner(r, "<")
            if inner_ps is not None and _subst_contains_remote_fetch(inner_ps, depth + 1):
                return True
        for sub in op.subst_cmds:
            if _subst_contains_remote_fetch(sub, depth + 1):
                return True
    return False


def _extract_awk_shell_cmds(rest: list[str]) -> tuple[list[str], bool]:
    """Extract shell commands passed to `awk` `system(...)` or `\"cmd\" | getline`, and report whether awk acts as a pipe exec sink."""
    awk_vars: dict[str, str] = {}
    prog: str | None = None
    has_prog_file = False
    val_flags = frozenset({"-F", "-f", "-v", "-W", "--field-separator", "--file", "--assign"})
    i = 0
    n = len(rest)
    after_dd = False
    while i < n:
        tok = rest[i]
        if after_dd:
            if not has_prog_file and prog is None:
                prog = tok
            break
        if tok == "--":
            after_dd = True
            i += 1
            continue
        if tok in ("-v", "--assign") and i + 1 < n:
            m = VAR_ASSIGN_RE.match(rest[i + 1])
            if m:
                awk_vars[m.group(1)] = m.group(2)
            i += 2
            continue
        if tok.startswith("-v") and len(tok) > 2:
            m = VAR_ASSIGN_RE.match(tok[2:])
            if m:
                awk_vars[m.group(1)] = m.group(2)
            i += 1
            continue
        if tok in ("-f", "--file"):
            has_prog_file = True
            i += 2
            continue
        if tok in val_flags:
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        if not has_prog_file:
            prog = tok
        break

    if not prog:
        return [], False

    # Lightweight linear lexer over awk program (separates strings, identifiers, and punctuation; skips `#` comments)
    tokens: list[tuple[str, str]] = []  # (kind: "str"|"ident"|"op", text)
    p = 0
    pn = len(prog)
    while p < pn:
        ch = prog[p]
        if ch in " \t\r\n":
            p += 1
            continue
        if ch == "#":
            nl = prog.find("\n", p)
            p = pn if nl == -1 else nl + 1
            continue
        if ch == '"':
            p += 1
            buf: list[str] = []
            while p < pn and prog[p] != '"':
                if prog[p] == "\\" and p + 1 < pn:
                    nxt = prog[p + 1]
                    buf.append("\n" if nxt == "n" else ("\t" if nxt == "t" else nxt))
                    p += 2
                else:
                    buf.append(prog[p])
                    p += 1
            if p < pn and prog[p] == '"':
                p += 1
            tokens.append(("str", "".join(buf)))
            continue
        if ch.isalpha() or ch == "_":
            q = p + 1
            while q < pn and (prog[q].isalnum() or prog[q] == "_"):
                q += 1
            tokens.append(("ident", prog[p:q]))
            p = q
            continue
        tokens.append(("op", ch))
        p += 1

    cmds: list[str] = []
    is_pipe_sink = False
    tn = len(tokens)
    k = 0
    while k < tn:
        kind, val = tokens[k]
        # Track simple literal string variable assignments: `c = "curl ..." " | sh"`
        if kind == "ident" and k + 2 < tn and tokens[k + 1] == ("op", "="):
            parts: list[str] = []
            j = k + 2
            while j < tn and tokens[j][0] in ("str", "ident"):
                if tokens[j][0] == "str":
                    parts.append(tokens[j][1])
                elif tokens[j][1] in awk_vars:
                    parts.append(awk_vars[tokens[j][1]])
                else:
                    break
                j += 1
            if parts:
                awk_vars[val] = "".join(parts)
        # Inspect `system(...)`
        if kind == "ident" and val == "system" and k + 1 < tn and tokens[k + 1] == ("op", "("):
            is_pipe_sink = True
            depth_p = 1
            j = k + 2
            arg_parts: list[str] = []
            while j < tn and depth_p > 0:
                tk, tv = tokens[j]
                if tk == "op" and tv == "(":
                    depth_p += 1
                elif tk == "op" and tv == ")":
                    depth_p -= 1
                    if depth_p == 0:
                        break
                elif depth_p == 1:
                    if tk == "str":
                        arg_parts.append(tv)
                    elif tk == "ident" and tv in awk_vars:
                        arg_parts.append(awk_vars[tv])
                j += 1
            joined_arg = "".join(arg_parts).strip()
            if joined_arg:
                cmds.append(joined_arg)
            k = j + 1
            continue
        # Inspect `"cmd" | getline` or `var | getline`
        if kind in ("str", "ident") and k + 2 < tn and tokens[k + 1] == ("op", "|") and tokens[k + 2] == ("ident", "getline"):
            cand = val if kind == "str" else awk_vars.get(val, "")
            if cand.strip():
                cmds.append(cand.strip())
        # Inspect `print | "sh"` / `print | "/bin/bash"`
        if kind == "op" and val == "|" and k + 1 < tn and tokens[k + 1][0] == "str":
            pipe_target = tokens[k + 1][1].strip()
            if pipe_target:
                first_w = pipe_target.split(None, 1)[0]
                if _exe_name(first_w) in (SHELL_PIPE_SINKS | RUNTIME_PIPE_SINKS):
                    is_pipe_sink = True
                    cmds.append(pipe_target)
        k += 1
    return cmds, is_pipe_sink


def _extract_script_c_cmds(rest: list[str]) -> list[str]:
    """Extract inline shell commands passed to Linux util-linux `script -c <cmd>` / `--command=<cmd>`."""
    cmds: list[str] = []
    i = 0
    n = len(rest)
    while i < n:
        tok = rest[i]
        if tok == "--":
            break
        if tok in ("-c", "--command") and i + 1 < n:
            cmds.append(rest[i + 1])
            i += 2
            continue
        if tok.startswith("--command="):
            cmds.append(tok.split("=", 1)[1])
            i += 1
            continue
        if tok in ("-t", "--timing"):
            i += 2
            continue
        i += 1
    return cmds


def _is_base64_decode_segment(exe: str, rest: list[str]) -> bool:
    if exe in ("base64", "gbase64"):
        for tok in rest:
            if tok == "--":
                break
            if tok in ("-d", "-D", "--decode"):
                return True
            if tok.startswith("-") and not tok.startswith("--") and any(c in ("d", "D") for c in tok[1:]):
                return True
        return False
    if exe == "openssl" and rest:
        sub = rest[0].lower()
        if sub == "base64":
            return any(t in ("-d", "--decode") for t in rest[1:])
        if sub == "enc":
            has_b64 = any(t in ("-base64", "-a") for t in rest[1:])
            has_dec = any(t in ("-d", "--decode") for t in rest[1:])
            return has_b64 and has_dec
    return False


def _safe_b64_decode(text: str, max_bytes: int = MAX_BASE64_DECODE_BYTES) -> str | None:
    """Safely decode a base64 payload with a strict size cap; returns None if invalid or oversized."""
    if not text or len(text) > max_bytes * 2:
        return None
    cleaned = re.sub(r"\s+", "", text)
    if not cleaned or len(cleaned) > max_bytes:
        return None
    rem = len(cleaned) % 4
    if rem == 1:
        return None
    if rem:
        cleaned += "=" * (4 - rem)
    import base64

    try:
        raw = base64.b64decode(cleaned.encode("ascii"), validate=True)
    except Exception:
        try:
            raw = base64.urlsafe_b64decode(cleaned.encode("ascii"))
        except Exception:
            return None
    if not raw or len(raw) > max_bytes:
        return None
    return raw.decode("utf-8", errors="replace")


def _unescape_printf_str(s: str) -> str:
    """Decode common POSIX `printf` / `echo -e` backslash escapes without raising."""
    if "\\" not in s:
        return s
    out: list[str] = []
    n = len(s)
    i = 0
    simple = {"n": "\n", "r": "\r", "t": "\t", "a": "\a", "b": "\b", "f": "\f", "v": "\v", "\\": "\\"}
    hex_chars = "0123456789abcdefABCDEF"
    oct_chars = "01234567"
    while i < n:
        if s[i] != "\\" or i + 1 >= n:
            out.append(s[i])
            i += 1
            continue
        esc = s[i + 1]
        if esc in simple:
            out.append(simple[esc])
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
        else:
            out.append(s[i : i + 2])
            i += 2
    return "".join(out)


def _extract_echo_printf_payload(exe: str, rest: list[str]) -> str | None:
    """Reconstruct the stdout text emitted by `echo` or `printf` for downstream pipe inspection."""
    if not rest:
        return None
    if exe == "echo":
        i = 0
        interpret_escapes = False
        while i < len(rest) and re.match(r"^-[neE]+$", rest[i]):
            for ch in rest[i][1:]:
                if ch == "e":
                    interpret_escapes = True
                elif ch == "E":
                    interpret_escapes = False
            i += 1
        body = " ".join(rest[i:])
        if not body:
            return None
        if interpret_escapes:
            body = _unescape_printf_str(body)
        return body[:MAX_BASE64_DECODE_BYTES]

    if exe == "printf":
        i = 0
        if i < len(rest) and rest[i] == "--":
            i += 1
        if i >= len(rest):
            return None
        fmt = rest[i]
        args = rest[i + 1 :]
        if not args:
            return _unescape_printf_str(fmt)[:MAX_BASE64_DECODE_BYTES]
        out: list[str] = []
        arg_idx = 0
        total_len = 0
        spec_re = re.compile(r"%(%|[-+ #0]*\d*(?:\.\d+)?[sbcdiuoxXfFeEgG])")
        # Repeat format string while args remain (POSIX printf behavior), strictly capped
        max_passes = min(len(args) + 1, 64)
        for _ in range(max_passes):
            prev_idx = arg_idx
            pos = 0
            for m in spec_re.finditer(fmt):
                if m.start() > pos:
                    lit = _unescape_printf_str(fmt[pos : m.start()])
                    out.append(lit)
                    total_len += len(lit)
                spec = m.group(1)
                if spec == "%":
                    out.append("%")
                    total_len += 1
                else:
                    val = args[arg_idx] if arg_idx < len(args) else ""
                    arg_idx += 1
                    if spec.endswith("b"):
                        val = _unescape_printf_str(val)
                    out.append(val)
                    total_len += len(val)
                pos = m.end()
                if total_len >= MAX_BASE64_DECODE_BYTES:
                    break
            if pos < len(fmt) and total_len < MAX_BASE64_DECODE_BYTES:
                tail = _unescape_printf_str(fmt[pos:])
                out.append(tail)
                total_len += len(tail)
            if total_len >= MAX_BASE64_DECODE_BYTES or arg_idx >= len(args) or arg_idx == prev_idx:
                break
        res = "".join(out)[:MAX_BASE64_DECODE_BYTES]
        return res or None

    return None


def _inline_subshell_execs_stdin(code: str) -> bool:
    """True if an inline subshell body (`sh -c '...'`) explicitly executes stdin (`eval "$(cat)"`, `source /dev/stdin`, `sh`)."""
    return bool(_SUBSHELL_INLINE_STDIN_EXEC_RE.search(code))


def _extract_tar_info(rest: list[str]) -> tuple[bool, str | None, str | None, bool]:
    """Return (is_extract, chdir_target, archive_file, is_create) for `tar` invocations."""
    is_extract = False
    is_create = False
    tar_dir: str | None = None
    archive_file: str | None = None
    i = 0
    n = len(rest)
    # Traditional bundled first arg without leading dash (e.g. `tar xzf a.tgz -C /tmp`)
    if n > 0 and not rest[0].startswith("-") and re.match(r"^[A-Za-z0-9]+$", rest[0]) and "/" not in rest[0]:
        key = rest[0]
        if "x" in key:
            is_extract = True
        if "c" in key:
            is_create = True
        i = 1
        if "f" in key and i < n:
            archive_file = rest[i]
            i += 1
    while i < n:
        tok = rest[i]
        if tok == "--":
            break
        if tok in ("--extract", "--get"):
            is_extract = True
            i += 1
            continue
        if tok == "--create":
            is_create = True
            i += 1
            continue
        if tok in ("-C", "--directory") and i + 1 < n:
            tar_dir = rest[i + 1]
            i += 2
            continue
        if tok.startswith("--directory="):
            tar_dir = tok.split("=", 1)[1]
            i += 1
            continue
        if tok.startswith("-C") and len(tok) > 2:
            tar_dir = tok[2:]
            i += 1
            continue
        if tok in ("-f", "--file") and i + 1 < n:
            archive_file = rest[i + 1]
            i += 2
            continue
        if tok.startswith("--file="):
            archive_file = tok.split("=", 1)[1]
            i += 1
            continue
        if tok.startswith("-") and not tok.startswith("--") and len(tok) > 1:
            flags = tok[1:]
            j = 0
            consumed_next = False
            while j < len(flags):
                ch = flags[j]
                if ch == "x":
                    is_extract = True
                elif ch == "c":
                    is_create = True
                elif ch == "f":
                    if j + 1 < len(flags):
                        archive_file = flags[j + 1 :]
                    elif i + 1 < n:
                        archive_file = rest[i + 1]
                        consumed_next = True
                    break
                elif ch == "C":
                    if j + 1 < len(flags):
                        tar_dir = flags[j + 1 :]
                    elif i + 1 < n:
                        tar_dir = rest[i + 1]
                        consumed_next = True
                    break
                j += 1
            i += 2 if consumed_next else 1
            continue
        i += 1
    return is_extract, tar_dir, archive_file, is_create


def _extract_file_reader_inputs(exe: str, rest: list[str], in_redirs: list[str]) -> list[str]:
    """Extract input file paths read by `cat`/`head`/`tail`/`tac`/`dd`/`base64`."""
    files: list[str] = [r for r in in_redirs if r and not r.startswith("<(")]
    if exe == "dd":
        for t in rest:
            if t.startswith("if=") and len(t) > 3:
                files.append(t[3:])
        return files
    val_flags: frozenset[str]
    if exe in ("head", "tail"):
        val_flags = frozenset({"-n", "-c", "--lines", "--bytes", "-s", "--sleep-interval", "--pid"})
    elif exe in ("base64", "gbase64"):
        val_flags = frozenset({"-w", "--wrap", "-b", "--break", "-o", "--output"})
    else:
        val_flags = frozenset()
    i = 0
    n = len(rest)
    after_dd = False
    while i < n:
        tok = rest[i]
        if after_dd:
            if tok != "-":
                files.append(tok)
            i += 1
            continue
        if tok == "--":
            after_dd = True
            i += 1
            continue
        if exe in ("base64", "gbase64") and tok in ("-i", "--input") and i + 1 < n:
            if rest[i + 1] != "-":
                files.append(rest[i + 1])
            i += 2
            continue
        if tok in val_flags:
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        if tok != "-":
            files.append(tok)
        i += 1
    return files


def _target_in_fetched_dirs(exec_target: str, fetched_dirs: set[str]) -> bool:
    if not exec_target or not fetched_dirs:
        return False
    for fd in fetched_dirs:
        if fd in ("", "."):
            if not exec_target.startswith(("/", "~", "$", "%", "..")):
                return True
        else:
            prefix = fd.rstrip("/")
            if exec_target == prefix or exec_target.startswith(prefix + "/"):
                return True
    return False


def _expand_shell_vars_in_token(tok: str, shell_vars: dict[str, str]) -> str:
    if not shell_vars or "$" not in tok:
        return tok

    def _sub(m: re.Match[str]) -> str:
        name = m.group(1) or m.group(2)
        return shell_vars[name] if name in shell_vars else m.group(0)

    return _SHELL_VAR_REF_RE.sub(_sub, tok)


def _update_shell_vars(argv: list[str], shell_vars: dict[str, str]) -> dict[str, str]:
    """Track simple literal shell variable assignments; returns effective per-op variable mapping."""
    if not argv:
        return shell_vars
    cmd0 = _exe_name(argv[0])
    if cmd0 == "unset":
        for tok in argv[1:]:
            if not tok.startswith("-"):
                shell_vars.pop(tok, None)
        return shell_vars

    idx = 0
    is_decl = False
    if cmd0 in SHELL_DECL_KEYWORDS:
        is_decl = True
        idx = 1
        while idx < len(argv) and argv[idx].startswith("-"):
            idx += 1

    assigns: list[tuple[str, str]] = []
    while idx < len(argv):
        tok = argv[idx]
        if "=" not in tok:
            break
        m = VAR_ASSIGN_RE.match(tok)
        if not m:
            break
        assigns.append((m.group(1), m.group(2)))
        idx += 1

    if not assigns:
        return shell_vars

    # If there is a command token after `VAR=val`, assignments scope ONLY to this command (inline env)
    has_trailing_cmd = (not is_decl) and (idx < len(argv))
    target_map = dict(shell_vars) if has_trailing_cmd else shell_vars

    for var_name, raw_val in assigns:
        if "$(" in raw_val or "`" in raw_val or MKTEMP_ASSIGN_VAL_RE.match(raw_val):
            target_map.pop(var_name, None)
            continue
        expanded = _expand_shell_vars_in_token(raw_val, target_map)
        if "$" in expanded or len(expanded) > MAX_SHELL_VAR_LEN:
            target_map.pop(var_name, None)
            continue
        if len(target_map) < MAX_SHELL_VARS or var_name in target_map:
            target_map[var_name] = expanded

    return target_map


def _classify_read_files_taint(
    read_files: list[str],
    *,
    cur_dir: str,
    in_temp_dir: bool,
    fetched_to_temp: bool,
    fetched_targets: set[str],
    fetched_dirs: set[str],
    mktemp_vars: dict[str, int],
    block_temp_exec: bool,
) -> str:
    """Return rule code (`TEMP_DIR_FETCH_AND_EXEC` | `REMOTE_FETCH_AND_EXEC` | `TEMP_DIR_DIRECT_EXEC`) or ''."""
    for rf in read_files:
        norm_rf = _norm_exec_target(rf, cur_dir)
        is_tmp = (
            _is_temp_path(rf)
            or _is_temp_path(norm_rf)
            or _is_mktemp_var_ref(rf, mktemp_vars)
            or (in_temp_dir and not re.match(r"^(?:[/~$%]|[A-Za-z]:[\\/])", rf))
        )
        is_fetched = (
            (norm_rf and norm_rf in fetched_targets)
            or (norm_rf and _target_in_fetched_dirs(norm_rf, fetched_dirs))
            or (fetched_to_temp and is_tmp)
        )
        if is_fetched:
            return "TEMP_DIR_FETCH_AND_EXEC" if is_tmp else "REMOTE_FETCH_AND_EXEC"
        if block_temp_exec and is_tmp:
            return "TEMP_DIR_DIRECT_EXEC"
    return ""


def _subst_reads_tainted_file(
    sc: str,
    *,
    cur_dir: str,
    in_temp_dir: bool,
    fetched_to_temp: bool,
    fetched_targets: set[str],
    fetched_dirs: set[str],
    mktemp_vars: dict[str, int],
    shell_vars: dict[str, str],
    block_temp_exec: bool,
) -> str:
    """Check if command substitution text (`cat /tmp/a.sh`, `</tmp/a.sh`, `head /tmp/a.sh`) reads a tainted/temp file."""
    for sub_op in _parse_command_ops(sc):
        sub_argv = [_expand_shell_vars_in_token(t, shell_vars) for t in sub_op.argv]
        sub_in = [_expand_shell_vars_in_token(r, shell_vars) for r in sub_op.in_redirs]
        sub_core, sub_dir = _strip_leading_wrappers_with_chdir(sub_argv, cur_dir)
        sub_in_temp = in_temp_dir if sub_dir == cur_dir else (_is_temp_dir(sub_dir) or _is_mktemp_var_ref(sub_dir, mktemp_vars))
        read_files: list[str] = []
        if not sub_core and sub_in:
            # Bash fast file read idiom `$(</tmp/a.sh)`
            read_files = [r for r in sub_in if r and not r.startswith("<(")]
        elif sub_core:
            sub_exe = _exe_name(sub_core[0])
            if sub_exe in FILE_READER_BINS:
                read_files = _extract_file_reader_inputs(sub_exe, sub_core[1:], sub_in)
        if read_files:
            kind = _classify_read_files_taint(
                read_files,
                cur_dir=sub_dir,
                in_temp_dir=sub_in_temp,
                fetched_to_temp=fetched_to_temp,
                fetched_targets=fetched_targets,
                fetched_dirs=fetched_dirs,
                mktemp_vars=mktemp_vars,
                block_temp_exec=block_temp_exec,
            )
            if kind:
                return kind
    return ""


def _taint_rule_reason(rule_code: str) -> tuple[str, str]:
    if rule_code == "TEMP_DIR_FETCH_AND_EXEC":
        return (
            "TEMP_DIR_FETCH_AND_EXEC",
            "skillvet guard blocked downloading remote content into a temporary "
            "directory and executing it (`curl/wget -> /tmp -> exec`). Inspect the "
            "downloaded file read-only before running, or set SKILLVET_HOOK_DISABLE=1 "
            "only after explicit human approval.",
        )
    if rule_code == "REMOTE_FETCH_AND_EXEC":
        return (
            "REMOTE_FETCH_AND_EXEC",
            "skillvet guard blocked downloading a remote file and executing it in the "
            "same command (`curl/wget -o <file> && exec <file>`). Inspect the downloaded "
            "file read-only first, or set SKILLVET_HOOK_DISABLE=1 after explicit human approval.",
        )
    return (
        "TEMP_DIR_DIRECT_EXEC",
        "skillvet strict guard blocked executing a script or binary from a "
        "temporary directory (`noexec`-style protection). Move vetted scripts "
        "into the workspace or set SKILLVET_HOOK_DISABLE=1 after human approval.",
    )


def _procsub_contains_remote_fetch(inner: str) -> bool:
    return _subst_contains_remote_fetch(inner)


def _procsub_is_pipe_sink(inner: str) -> bool:
    for op in _parse_command_ops(inner):
        core = _strip_leading_wrappers(op.argv)
        if core and _is_pipe_exec_sink(_exe_name(core[0]), core[1:]):
            return True
    return False


def _parse_xargs_command(rest: list[str]) -> tuple[list[str], str | None]:
    """Return (target_command_argv, replace_str) from `xargs` arguments (including BSD `-J`)."""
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


def _iex_is_strictly_loopback(joined_rest: str) -> bool:
    """True only when a PowerShell `iex (irm ...)` command strictly fetches a literal loopback URL."""
    stripped = _strip_inline_comments("python3", joined_rest)
    urls = URL_RE.findall(stripped)
    if not urls or any(not _is_loopback_url(u) for u in urls):
        return False
    # Reject dynamic concatenation / join expressions
    if re.search(r"['\"]\s*\+|\+\s*['\"]|-join\b", stripped, re.IGNORECASE):
        return False
    # Reject any non-loopback schemeless host token outside headers/comments
    for raw_tok in re.split(r"[\s()]+", stripped):
        tok = raw_tok.strip("\"'`,;")
        if not tok or tok.startswith(("-", "@", "{", "}", "$")):
            continue
        if "=" in tok and not tok.lower().startswith("http"):
            tok = tok.split("=", 1)[1].strip("\"'`,;")
        if not tok:
            continue
        if URL_RE.match(tok):
            if not _is_loopback_url(tok):
                return False
            continue
        if _token_is_remote_target(tok):
            return False
    return True


def _executor_exec_texts(exe: str, rest: list[str]) -> list[str]:
    """Return the argument texts actually executed by a script/shell executor."""
    if exe in ("eval", "exec", "iex", "invoke-expression"):
        return rest
    parsed = _parse_interpreter_invocation(exe, rest)
    if parsed.mode == "inline" and parsed.inline_code:
        return [parsed.inline_code]
    if parsed.mode == "file" and parsed.script_file:
        return [parsed.script_file]
    return []


def check_segment(
    seg: list[str],
    depth: int = 0,
    *,
    block_temp_exec: bool = False,
    cur_dir: str = "",
    subst_cmds: list[str] | None = None,
    shell_vars: dict[str, str] | None = None,
) -> tuple[str, str] | None:
    """Inspect a single shell command segment.

    Returns (rule_code, human_reason) if blocked, otherwise None.
    """
    if depth > MAX_UNWRAP_DEPTH:
        return None
    core, cur_dir = _strip_leading_wrappers_with_chdir(seg, cur_dir)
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
    # Uses already-parsed `subst_cmds` (zero regex backtracking, ignores single-quoted literals).
    if exe in SCRIPT_EXECUTORS and rest and subst_cmds:
        exec_texts = _executor_exec_texts(exe, rest)
        if exec_texts:
            joined_exec = "\n".join(exec_texts)
            for sc in subst_cmds:
                if (f"$({sc})" in joined_exec or f"`{sc}`" in joined_exec) and _subst_contains_remote_fetch(sc):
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
                " ".join(eval_args), depth + 1, block_temp_exec=block_temp_exec, cwd=cur_dir, initial_vars=shell_vars
            )
            if hit:
                return hit

    # Unwrap `sh -c "..."`, `bash -o errexit -c "..."`, `zsh -1c "..."`, `pwsh -Command "..."`
    if exe in SUBSHELL_BINS and rest:
        parsed_sub = _parse_interpreter_invocation(exe, rest)
        if parsed_sub.mode == "inline" and parsed_sub.inline_code:
            hit = _inspect_command_depth(
                parsed_sub.inline_code, depth + 1, block_temp_exec=block_temp_exec, cwd=cur_dir, initial_vars=shell_vars
            )
            if hit:
                return hit

    # Unwrap macOS `osascript -e 'do shell script "..."'` / JXA `doShellScript(...)`
    if exe == "osascript" and rest:
        parsed_osa = _parse_interpreter_invocation("osascript", rest)
        if parsed_osa.mode == "inline" and parsed_osa.inline_code:
            for inner_cmd in _extract_osascript_shell_cmds(parsed_osa.inline_code):
                hit = _inspect_command_depth(
                    inner_cmd, depth + 1, block_temp_exec=block_temp_exec, cwd=cur_dir, initial_vars=shell_vars
                )
                if hit:
                    return hit

    # Inspect `awk` programs containing `system(...)` or `"cmd" | getline`
    if exe in AWK_BINS and rest:
        awk_cmds, _ = _extract_awk_shell_cmds(rest)
        for inner_cmd in awk_cmds:
            hit = _inspect_command_depth(
                inner_cmd, depth + 1, block_temp_exec=block_temp_exec, cwd=cur_dir, initial_vars=shell_vars
            )
            if hit:
                return hit

    # Inspect Linux `script -c <cmd>`
    if exe == "script" and rest:
        for inner_cmd in _extract_script_c_cmds(rest):
            hit = _inspect_command_depth(
                inner_cmd, depth + 1, block_temp_exec=block_temp_exec, cwd=cur_dir, initial_vars=shell_vars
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
                    hit = check_segment(
                        sub_cmd,
                        depth=depth + 1,
                        block_temp_exec=block_temp_exec,
                        cur_dir=cur_dir,
                        subst_cmds=subst_cmds,
                    )
                    if hit:
                        return hit
                i = j + 1
            else:
                i += 1

    # Recursively inspect `xargs ... <cmd>`
    if exe == "xargs" and rest:
        xargs_cmd, _ = _parse_xargs_command(rest)
        if xargs_cmd:
            hit = check_segment(
                xargs_cmd,
                depth=depth + 1,
                block_temp_exec=block_temp_exec,
                cur_dir=cur_dir,
                subst_cmds=subst_cmds,
            )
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
            if not _iex_is_strictly_loopback(joined_rest):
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

    # Detect `skills add` / `npx skills add` / `npx -p skills add` / `bunx skills add` / `pnpm dlx skills add` / `npm x skills add`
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
        elif pos and _has_skills_package_flag(rest):
            pkg_args = pos
    elif exe in ("pnpm", "yarn", "npm", "bun") and rest:
        # Skip leading global flags (e.g. `npm --quiet exec`, `npm x`, `pnpm --silent dlx`, `pnpm -C /tmp dlx`)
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
                or (exe == "npm" and sub in ("exec", "x"))
                or (exe == "bun" and sub == "x")
            ):
                for call_cmd in _extract_runner_call_cmds(sub_rest, runner_val_flags):
                    hit = _inspect_command_depth(call_cmd, depth + 1, block_temp_exec=block_temp_exec, cwd=cur_dir)
                    if hit:
                        return hit
                pos = _extract_runner_positionals(sub_rest, runner_val_flags)
                if pos and SKILLS_PKG_RE.match(pos[0]):
                    pkg_args = pos[1:]
                elif pos and _has_skills_package_flag(sub_rest):
                    pkg_args = pos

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


def _check_exec_targets(
    target_core: list[str],
    *,
    in_temp_dir: bool,
    mktemp_vars: dict[str, int],
    fetched_to_temp: bool,
    fetched_targets: set[str],
    fetched_dirs: set[str] | None = None,
    cur_dir: str,
    block_temp_exec: bool,
    in_redirs: list[str] | None = None,
) -> tuple[str, str] | None:
    """Check whether a command executes a temp-dir file, mktemp variable, or freshly fetched target/extracted dir."""
    if not target_core:
        return None
    fdirs = fetched_dirs or set()
    is_temp_exec = _is_temp_exec_segment(target_core, in_temp_dir, mktemp_vars, in_redirs=in_redirs)
    if is_temp_exec and fetched_to_temp:
        return _taint_rule_reason("TEMP_DIR_FETCH_AND_EXEC")

    if fetched_targets or fdirs:
        exec_target = _extract_exec_target(target_core, cur_dir, in_redirs=in_redirs)
        if exec_target and (exec_target in fetched_targets or _target_in_fetched_dirs(exec_target, fdirs)):
            if _is_temp_path(exec_target) or in_temp_dir or _is_mktemp_var_ref(exec_target, mktemp_vars):
                return _taint_rule_reason("TEMP_DIR_FETCH_AND_EXEC")
            return _taint_rule_reason("REMOTE_FETCH_AND_EXEC")

    if is_temp_exec and block_temp_exec:
        return _taint_rule_reason("TEMP_DIR_DIRECT_EXEC")

    # Also inspect 1-level inline subshell (e.g. `find /tmp -exec sh -c 'sh {}' \;` or `sh -c 'sh "$1"' _ /tmp/a.sh`)
    exe = _exe_name(target_core[0])
    rest = target_core[1:]
    if exe in SUBSHELL_BINS and rest:
        parsed = _parse_interpreter_invocation(exe, rest)
        if parsed.mode == "inline" and parsed.inline_code:
            for inner_op in _parse_command_ops(parsed.inline_code):
                inner_core, inner_dir = _strip_leading_wrappers_with_chdir(inner_op.argv, cur_dir)
                if not inner_core:
                    continue
                inner_in_temp = in_temp_dir if inner_dir == cur_dir else (_is_temp_dir(inner_dir) or _is_mktemp_var_ref(inner_dir, mktemp_vars))
                inner_is_temp = _is_temp_exec_segment(inner_core, inner_in_temp, mktemp_vars, in_redirs=inner_op.in_redirs)
                if inner_is_temp and fetched_to_temp:
                    return _taint_rule_reason("TEMP_DIR_FETCH_AND_EXEC")
                if fetched_targets or fdirs:
                    inner_target = _extract_exec_target(inner_core, inner_dir, in_redirs=inner_op.in_redirs)
                    if inner_target and (inner_target in fetched_targets or _target_in_fetched_dirs(inner_target, fdirs)):
                        if _is_temp_path(inner_target) or inner_in_temp or _is_mktemp_var_ref(inner_target, mktemp_vars):
                            return _taint_rule_reason("TEMP_DIR_FETCH_AND_EXEC")
                        return _taint_rule_reason("REMOTE_FETCH_AND_EXEC")
                if inner_is_temp and block_temp_exec:
                    return _taint_rule_reason("TEMP_DIR_DIRECT_EXEC")
            # Positional args passed to inline subshell (e.g. `sh -c 'sh "$1"' _ /tmp/a.sh`)
            if parsed.remaining_args and re.search(r"\$[0-9@*]|\$\{[0-9@*]\}", parsed.inline_code):
                for arg in parsed.remaining_args:
                    if arg in ("_", "--", "-"):
                        continue
                    norm_arg = _norm_exec_target(arg, cur_dir)
                    is_tmp_arg = _is_temp_path(arg) or _is_mktemp_var_ref(arg, mktemp_vars)
                    if is_tmp_arg and fetched_to_temp:
                        return _taint_rule_reason("TEMP_DIR_FETCH_AND_EXEC")
                    if norm_arg and (norm_arg in fetched_targets or _target_in_fetched_dirs(norm_arg, fdirs)):
                        if is_tmp_arg or in_temp_dir:
                            return _taint_rule_reason("TEMP_DIR_FETCH_AND_EXEC")
                        return _taint_rule_reason("REMOTE_FETCH_AND_EXEC")
                    if is_tmp_arg and block_temp_exec:
                        return _taint_rule_reason("TEMP_DIR_DIRECT_EXEC")
    return None


def _extract_find_search_paths(rest: list[str]) -> list[str]:
    """Return positional search paths preceding find's first expression predicate."""
    paths: list[str] = []
    i = 0
    while i < len(rest):
        tok = rest[i]
        if tok in ("-H", "-L", "-P", "-E", "-X", "-d", "-s", "-x"):
            i += 1
            continue
        if tok == "-f" and i + 1 < len(rest):
            paths.append(rest[i + 1])
            i += 2
            continue
        if tok.startswith("-") or tok in ("(", "!", ","):
            break
        paths.append(tok)
        i += 1
    return paths or ["."]


def _expand_find_candidate_paths(
    search_paths: list[str],
    cur_dir: str,
    fetched_targets: set[str],
    mktemp_vars: dict[str, int],
) -> list[str]:
    """Build candidate file paths that `find <search_paths>` may yield for `{}` / `xargs`."""
    cands: list[str] = []
    for sp in search_paths:
        cands.append(sp)
        norm_sp = _norm_exec_target(sp, cur_dir)
        if _is_temp_dir(sp) or _is_temp_dir(norm_sp) or _is_mktemp_var_ref(sp, mktemp_vars):
            cands.append(f"{sp.rstrip('/')}/__find_match__")
        elif sp in (".", "./"):
            cands.append("./__find_match__")
        if fetched_targets and norm_sp:
            prefix = norm_sp.rstrip("/")
            for ft in fetched_targets:
                if ft == norm_sp or (prefix in (".", "") and "/" not in ft) or ft.startswith(prefix + "/"):
                    cands.append(ft)
    return cands


def _extract_pipe_arg_tokens(
    exe: str,
    rest: list[str],
    cur_dir: str,
    fetched_targets: set[str],
    mktemp_vars: dict[str, int],
) -> list[str]:
    """Extract likely filename/path tokens emitted to stdout by `echo`/`printf`/`find` for downstream `xargs`."""
    if exe == "echo":
        out: list[str] = []
        i = 0
        while i < len(rest) and rest[i] in ("-n", "-e", "-E", "-ne", "-en"):
            i += 1
        for tok in rest[i:]:
            parts = tok.split()
            out.extend(parts if parts else [tok])
        return out
    if exe == "printf" and rest:
        out = []
        i = 0
        while i < len(rest) and rest[i] == "--":
            i += 1
            break
        if i < len(rest):
            fmt = rest[i]
            args = rest[i + 1 :]
            if args:
                for tok in args:
                    parts = tok.split()
                    out.extend(parts if parts else [tok])
            else:
                cleaned = fmt.replace("\\n", " ").replace("\\0", " ").replace("\\t", " ")
                out.extend(p for p in cleaned.split() if p and not p.startswith("%"))
        return out
    if exe == "find":
        return _expand_find_candidate_paths(_extract_find_search_paths(rest), cur_dir, fetched_targets, mktemp_vars)
    return []


def _inspect_command_depth(
    cmd: str,
    depth: int,
    *,
    block_temp_exec: bool = False,
    cwd: str | None = None,
    initial_vars: dict[str, str] | None = None,
    _parsed_ops: list[_ParsedOp] | None = None,
) -> tuple[str, str] | None:
    if depth > MAX_UNWRAP_DEPTH or not cmd or not cmd.strip():
        return None

    ops = _parsed_ops if _parsed_ops is not None else _parse_command_ops(cmd)
    cur_dir = _norm_exec_target(cwd, "") if cwd else ""
    prev_dir = cur_dir
    in_temp_dir = _is_temp_dir(cur_dir) if cur_dir else False
    fetched_to_temp = False
    fetched_targets: set[str] = set()
    fetched_dirs: set[str] = set()
    mktemp_vars: dict[str, int] = {}
    shell_vars: dict[str, str] = dict(initial_vars) if initial_vars else {}
    pipe_has_remote_fetch = False
    pipe_fetched_kind = ""
    pipe_stdin_payloads: list[str] = []
    pipe_arg_tokens: list[str] = []

    subshell_dir_stack: list[tuple[str, str, bool, dict[str, str]]] = []
    # Each group frame: [incoming_remote_fetch: bool, incoming_fetched_kind: str, produced_remote_fetch: bool]
    group_state_stack: list[list[Any]] = []

    for op in ops:
        raw_argv = op.argv
        heredocs = op.heredocs
        subst_cmds = op.subst_cmds
        next_op = op.next_op

        for _ in range(op.subshell_opens):
            subshell_dir_stack.append((cur_dir, prev_dir, in_temp_dir, dict(shell_vars)))
        for _ in range(op.group_opens):
            group_state_stack.append([pipe_has_remote_fetch, pipe_fetched_kind, False])

        _update_mktemp_vars(raw_argv, mktemp_vars)
        op_vars = _update_shell_vars(raw_argv, shell_vars)

        # Expand tracked literal variables in command args and redirections (never rewriting leading VAR= LHS)
        argv = list(raw_argv)
        if op_vars:
            exp_idx = 0
            if argv and _exe_name(argv[0]) in SHELL_DECL_KEYWORDS:
                exp_idx = len(argv)  # Already expanded inside `_update_shell_vars`
            else:
                while exp_idx < len(argv) and ENV_ASSIGN_RE.match(argv[exp_idx]):
                    exp_idx += 1
            for k in range(exp_idx, len(argv)):
                argv[k] = _expand_shell_vars_in_token(argv[k], op_vars)
            out_redirs = [_expand_shell_vars_in_token(r, op_vars) for r in op.out_redirs]
            in_redirs = [_expand_shell_vars_in_token(r, op_vars) for r in op.in_redirs]
        else:
            out_redirs = op.out_redirs
            in_redirs = op.in_redirs

        core, op_dir = _strip_leading_wrappers_with_chdir(argv, cur_dir)
        op_in_temp = in_temp_dir if op_dir == cur_dir else (_is_temp_dir(op_dir) or _is_mktemp_var_ref(op_dir, mktemp_vars))

        if _is_guard_self_tamper(core, out_redirs, cur_dir=op_dir, heredocs=heredocs):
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
                    hit_in = _inspect_command_depth(
                        inner_in, depth + 1, block_temp_exec=block_temp_exec, cwd=op_dir, initial_vars=op_vars
                    )
                    if hit_in:
                        return hit_in
            for r in out_redirs:
                inner_out = _procsub_inner(r, ">")
                if inner_out is not None:
                    hit_out = _inspect_command_depth(
                        inner_out, depth + 1, block_temp_exec=block_temp_exec, cwd=op_dir, initial_vars=op_vars
                    )
                    if hit_out:
                        return hit_out

        # Recursively inspect active command substitutions `$(...)` / `` `...` ``
        # Check `bash -c "$(curl ...)"` first via `check_segment` so it reports REMOTE_FETCH_PIPE_EXEC directly
        if core:
            hit = check_segment(
                core,
                depth=depth,
                block_temp_exec=block_temp_exec,
                cur_dir=op_dir,
                subst_cmds=subst_cmds,
                shell_vars=op_vars,
            )
            if hit:
                return hit

            # Check `eval "$(cat /tmp/a.sh)"` / `bash -c "$(</tmp/a.sh)"` reading tainted or temp files
            exe_sub = _exe_name(core[0])
            if exe_sub in SCRIPT_EXECUTORS and core[1:] and subst_cmds:
                exec_texts = _executor_exec_texts(exe_sub, core[1:])
                if exec_texts:
                    joined_exec = "\n".join(exec_texts)
                    for sc in subst_cmds:
                        if f"$({sc})" in joined_exec or f"`{sc}`" in joined_exec:
                            taint_rule = _subst_reads_tainted_file(
                                sc,
                                cur_dir=op_dir,
                                in_temp_dir=op_in_temp,
                                fetched_to_temp=fetched_to_temp,
                                fetched_targets=fetched_targets,
                                fetched_dirs=fetched_dirs,
                                mktemp_vars=mktemp_vars,
                                shell_vars=op_vars,
                                block_temp_exec=block_temp_exec,
                            )
                            if taint_rule:
                                return _taint_rule_reason(taint_rule)

        for sc in subst_cmds:
            hit_sc = _inspect_command_depth(
                sc, depth + 1, block_temp_exec=block_temp_exec, cwd=op_dir, initial_vars=op_vars
            )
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
                                body, depth + 1, block_temp_exec=block_temp_exec, cwd=op_dir, initial_vars=op_vars
                            )
                            if hit_hd:
                                return hit_hd
                elif exe == "osascript":
                    parsed_hd = _parse_interpreter_invocation("osascript", rest)
                    if parsed_hd.mode == "stdin":
                        for body in heredocs:
                            for inner_cmd in _extract_osascript_shell_cmds(body):
                                hit_hd = _inspect_command_depth(
                                    inner_cmd, depth + 1, block_temp_exec=block_temp_exec, cwd=op_dir, initial_vars=op_vars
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
                    rest, op_dir, op_in_temp, fetched_to_temp, fetched_targets, mktemp_vars
                )

            # Pipeline stdin payload execution (`cat <<'EOF' | sh`, `echo '...' | sh`, `echo '<b64>' | base64 -d | sh`, `cat <<'EOF' | python3`)
            if pipe_stdin_payloads:
                if exe in SUBSHELL_BINS:
                    parsed_ps = _parse_interpreter_invocation(exe, rest)
                    if parsed_ps.mode == "stdin" or (
                        parsed_ps.mode == "inline"
                        and parsed_ps.inline_code
                        and _inline_subshell_execs_stdin(parsed_ps.inline_code)
                    ):
                        for body in pipe_stdin_payloads:
                            hit_ph = _inspect_command_depth(
                                body, depth + 1, block_temp_exec=block_temp_exec, cwd=op_dir, initial_vars=op_vars
                            )
                            if hit_ph:
                                return hit_ph
                elif exe == "osascript" and _parse_interpreter_invocation("osascript", rest).mode == "stdin":
                    for body in pipe_stdin_payloads:
                        for inner_cmd in _extract_osascript_shell_cmds(body):
                            hit_ph = _inspect_command_depth(
                                inner_cmd, depth + 1, block_temp_exec=block_temp_exec, cwd=op_dir, initial_vars=op_vars
                            )
                            if hit_ph:
                                return hit_ph
                elif exe in RUNTIME_PIPE_SINKS and _parse_interpreter_invocation(exe, rest).mode == "stdin":
                    if _is_guard_self_tamper(core, out_redirs, cur_dir=op_dir, heredocs=pipe_stdin_payloads):
                        return (
                            "GUARD_SELF_TAMPER",
                            "skillvet guard blocked modifying or uninstalling PreToolUse hook configuration "
                            "via piped script payload. Perform hook changes manually in your own terminal, or "
                            "set SKILLVET_HOOK_DISABLE=1 only after explicit human approval.",
                        )
                    for body in pipe_stdin_payloads:
                        if _is_inline_remote_fetch_exec_code(exe, body):
                            return (
                                "INLINE_REMOTE_FETCH_EXEC",
                                "skillvet guard blocked piped heredoc remote fetch-and-execute. "
                                "Inspect the remote payload read-only first, or set "
                                "SKILLVET_HOOK_DISABLE=1 after explicit human approval.",
                            )
                elif _is_base64_decode_segment(exe, rest) and next_op in PIPE_OPS:
                    decoded_payloads: list[str] = []
                    for body in pipe_stdin_payloads:
                        dec = _safe_b64_decode(body)
                        if dec:
                            decoded_payloads.append(dec)
                    pipe_stdin_payloads = decoded_payloads

            # Pipeline check: remote fetch -> ... -> shell/runtime interpreter (or tee / dd / xargs / tar -x / redirect)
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

                # Track `curl ... | tar -x... -C <dir>` target directory taint
                if exe in TAR_BINS:
                    is_extract, tar_dir, _, _ = _extract_tar_info(rest)
                    if is_extract:
                        eff_tar_dir = tar_dir if tar_dir is not None else (op_dir or ".")
                        norm_tar_dir = _norm_exec_target(eff_tar_dir, op_dir)
                        if norm_tar_dir:
                            fetched_dirs.add(norm_tar_dir)
                        if (
                            _is_temp_dir(eff_tar_dir)
                            or _is_temp_path(eff_tar_dir)
                            or _is_mktemp_var_ref(eff_tar_dir, mktemp_vars)
                            or (tar_dir is None and op_in_temp)
                        ):
                            fetched_to_temp = True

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
                    norm = _norm_exec_target(pt, op_dir)
                    if norm:
                        fetched_targets.add(norm)
                    if _is_temp_path(pt) or _is_temp_dir(pt) or _is_mktemp_var_ref(pt, mktemp_vars) or op_in_temp:
                        fetched_to_temp = True

            # Pipeline check: tainted/temp file reader (`cat`/`head`/`tail`) -> ... -> shell/runtime sink
            if pipe_fetched_kind:
                if _is_pipe_exec_sink(exe, rest) or (exe == "xargs" and _is_xargs_pipe_exec_sink(rest)):
                    return _taint_rule_reason(pipe_fetched_kind)
                for tok in list(rest) + list(out_redirs):
                    inner_out = _procsub_inner(tok, ">")
                    if inner_out is not None and _procsub_is_pipe_sink(inner_out):
                        return _taint_rule_reason(pipe_fetched_kind)

            # Track `tar -xf <fetched_archive> -C <dir>` directory taint across non-piped steps too
            if exe in TAR_BINS and (fetched_targets or fetched_to_temp or fetched_dirs):
                is_extract, tar_dir, archive_file, _ = _extract_tar_info(rest)
                if is_extract and archive_file and archive_file != "-":
                    norm_arch = _norm_exec_target(archive_file, op_dir)
                    is_tmp_arch = _is_temp_path(archive_file) or _is_mktemp_var_ref(archive_file, mktemp_vars)
                    if (
                        (norm_arch and norm_arch in fetched_targets)
                        or (norm_arch and _target_in_fetched_dirs(norm_arch, fetched_dirs))
                        or (fetched_to_temp and is_tmp_arch)
                    ):
                        eff_tar_dir = tar_dir if tar_dir is not None else (op_dir or ".")
                        norm_tar_dir = _norm_exec_target(eff_tar_dir, op_dir)
                        if norm_tar_dir:
                            fetched_dirs.add(norm_tar_dir)
                        if (
                            _is_temp_dir(eff_tar_dir)
                            or _is_temp_path(eff_tar_dir)
                            or _is_mktemp_var_ref(eff_tar_dir, mktemp_vars)
                            or (tar_dir is None and op_in_temp)
                        ):
                            fetched_to_temp = True

            if _is_remote_fetch(exe, rest):
                if next_op in PIPE_OPS:
                    pipe_has_remote_fetch = True
                if group_state_stack:
                    group_state_stack[-1][2] = True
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
                if _fetch_targets_temp_dir(exe, rest, out_redirs, op_in_temp, mktemp_vars):
                    fetched_to_temp = True
                fetched_targets.update(_extract_fetch_targets(exe, rest, out_redirs, op_dir))

            # File-reader taint propagation (`cat /tmp/a.sh | sh`, `head -n 50 /tmp/a.sh | bash`)
            if next_op in PIPE_OPS and exe in FILE_READER_BINS:
                read_files = _extract_file_reader_inputs(exe, rest, in_redirs)
                if read_files:
                    rf_kind = _classify_read_files_taint(
                        read_files,
                        cur_dir=op_dir,
                        in_temp_dir=op_in_temp,
                        fetched_to_temp=fetched_to_temp,
                        fetched_targets=fetched_targets,
                        fetched_dirs=fetched_dirs,
                        mktemp_vars=mktemp_vars,
                        block_temp_exec=block_temp_exec,
                    )
                    if rf_kind:
                        pipe_fetched_kind = rf_kind

            # Queue heredoc / `echo` / `printf` payloads for downstream pipe consumers (`| sh`, `| base64 -d | sh`, `| python3`)
            if next_op in PIPE_OPS:
                if heredocs and exe not in SUBSHELL_BINS and exe not in RUNTIME_PIPE_SINKS:
                    if _is_base64_decode_segment(exe, rest):
                        for body in heredocs:
                            dec = _safe_b64_decode(body)
                            if dec:
                                pipe_stdin_payloads.append(dec)
                    else:
                        pipe_stdin_payloads.extend(heredocs)
                elif exe in ("echo", "printf"):
                    ep_payload = _extract_echo_printf_payload(exe, rest)
                    if ep_payload:
                        pipe_stdin_payloads.append(ep_payload)

            # Check execution from temporary directory (including mktemp variables) or of a freshly fetched file/dir
            hit_exec = _check_exec_targets(
                core,
                in_temp_dir=op_in_temp,
                mktemp_vars=mktemp_vars,
                fetched_to_temp=fetched_to_temp,
                fetched_targets=fetched_targets,
                fetched_dirs=fetched_dirs,
                cur_dir=op_dir,
                block_temp_exec=block_temp_exec,
                in_redirs=in_redirs,
            )
            if hit_exec:
                return hit_exec

            # Also apply temp-exec / fetched-target / mktemp checks to `find -exec` and `xargs` inner target commands
            if exe == "find" and rest:
                find_cands = _expand_find_candidate_paths(
                    _extract_find_search_paths(rest), op_dir, fetched_targets, mktemp_vars
                )
                fi = 0
                while fi < len(rest):
                    if rest[fi] in ("-exec", "-execdir", "-ok", "-okdir"):
                        fj = fi + 1
                        sub_cmd: list[str] = []
                        while fj < len(rest) and rest[fj] not in (";", "+"):
                            sub_cmd.append(rest[fj])
                            fj += 1
                        sub_core, sub_dir = _strip_leading_wrappers_with_chdir(sub_cmd, op_dir)
                        if sub_core:
                            hit_sub = _check_exec_targets(
                                sub_core,
                                in_temp_dir=op_in_temp,
                                mktemp_vars=mktemp_vars,
                                fetched_to_temp=fetched_to_temp,
                                fetched_targets=fetched_targets,
                                fetched_dirs=fetched_dirs,
                                cur_dir=sub_dir,
                                block_temp_exec=block_temp_exec,
                            )
                            if hit_sub:
                                return hit_sub
                            if any("{}" in t for t in sub_core):
                                for cand in find_cands:
                                    expanded_sub, exp_dir = _strip_leading_wrappers_with_chdir(
                                        [t.replace("{}", cand) for t in sub_core], sub_dir
                                    )
                                    hit_cand = _check_exec_targets(
                                        expanded_sub,
                                        in_temp_dir=op_in_temp,
                                        mktemp_vars=mktemp_vars,
                                        fetched_to_temp=fetched_to_temp,
                                        fetched_targets=fetched_targets,
                                        fetched_dirs=fetched_dirs,
                                        cur_dir=exp_dir,
                                        block_temp_exec=block_temp_exec,
                                    )
                                    if hit_cand:
                                        return hit_cand
                        fi = fj + 1
                    else:
                        fi += 1

            if exe == "xargs" and rest:
                xargs_cmd, replace_str = _parse_xargs_command(rest)
                x_core, x_dir = _strip_leading_wrappers_with_chdir(xargs_cmd, op_dir)
                if x_core:
                    hit_x = _check_exec_targets(
                        x_core,
                        in_temp_dir=op_in_temp,
                        mktemp_vars=mktemp_vars,
                        fetched_to_temp=fetched_to_temp,
                        fetched_targets=fetched_targets,
                        fetched_dirs=fetched_dirs,
                        cur_dir=x_dir,
                        block_temp_exec=block_temp_exec,
                    )
                    if hit_x:
                        return hit_x
                    for pt in pipe_arg_tokens:
                        if replace_str:
                            cand_argv, cand_dir = _strip_leading_wrappers_with_chdir(
                                [t.replace(replace_str, pt) for t in x_core], x_dir
                            )
                        else:
                            cand_argv, cand_dir = _strip_leading_wrappers_with_chdir(x_core + [pt], x_dir)
                        hit_xpt = _check_exec_targets(
                            cand_argv,
                            in_temp_dir=op_in_temp,
                            mktemp_vars=mktemp_vars,
                            fetched_to_temp=fetched_to_temp,
                            fetched_targets=fetched_targets,
                            fetched_dirs=fetched_dirs,
                            cur_dir=cand_dir,
                            block_temp_exec=block_temp_exec,
                        )
                        if hit_xpt:
                            return hit_xpt

            if next_op in PIPE_OPS:
                emitted = _extract_pipe_arg_tokens(exe, rest, op_dir, fetched_targets, mktemp_vars)
                if emitted:
                    pipe_arg_tokens = emitted

        # Pop group/subshell state on closing `)` / `}` / `fi` / `done` / `esac`
        group_piped_fetch = False
        for _ in range(op.group_closes):
            if group_state_stack:
                _, _, g_had_fetch = group_state_stack.pop()
                if g_had_fetch:
                    group_piped_fetch = True
                    if group_state_stack:
                        group_state_stack[-1][2] = True
        for _ in range(op.subshell_closes):
            if subshell_dir_stack:
                cur_dir, prev_dir, in_temp_dir, shell_vars = subshell_dir_stack.pop()

        if next_op in PIPE_OPS:
            if group_piped_fetch:
                pipe_has_remote_fetch = True
        else:
            pipe_has_remote_fetch = any(frame[0] for frame in group_state_stack)
            pipe_fetched_kind = ""
            for frame in reversed(group_state_stack):
                if frame[1]:
                    pipe_fetched_kind = frame[1]
                    break
            if not group_state_stack:
                pipe_stdin_payloads.clear()
                pipe_arg_tokens.clear()

    return None


def inspect_command_string(
    cmd: str,
    *,
    block_temp_exec: bool | None = None,
    cwd: str | None = None,
    _parsed_ops: list[_ParsedOp] | None = None,
) -> tuple[str, str] | None:
    """Return (rule_code, reason) if `cmd` triggers any PreToolUse guard rule."""
    strict = is_strict_temp_exec_enabled() if block_temp_exec is None else block_temp_exec
    return _inspect_command_depth(cmd, 0, block_temp_exec=strict, cwd=cwd, _parsed_ops=_parsed_ops)


def _extract_payload_cwd(payload: dict[str, Any]) -> str | None:
    for key in ("cwd", "workingDirectory"):
        val = payload.get(key)
        if isinstance(val, str) and val.strip():
            return val
    tool_call = payload.get("toolCall")
    if isinstance(tool_call, dict):
        args = tool_call.get("args")
        if isinstance(args, dict):
            for key in ("Cwd", "cwd", "dir_path", "workingDirectory"):
                val = args.get(key)
                if isinstance(val, str) and val.strip():
                    return val
    for container_key in ("tool_input", "tool_info"):
        sub = payload.get(container_key)
        if isinstance(sub, dict):
            for key in ("cwd", "Cwd", "dir_path", "workingDirectory"):
                val = sub.get(key)
                if isinstance(val, str) and val.strip():
                    return val
    return None


def _looks_like_antigravity_payload(payload: dict[str, Any]) -> bool:
    if not isinstance(payload, dict):
        return False
    return any(
        k in payload
        for k in ("toolCall", "agent_action_name", "tool_info", "workspacePaths", "conversationId")
    )


def _detect_agent_and_command(payload: dict[str, Any], requested_agent: str) -> tuple[str, str | None]:
    """Extract (effective_agent, command_string) from Claude Code or Antigravity hook JSON."""
    tool_call = payload.get("toolCall")
    if isinstance(tool_call, dict):
        args = tool_call.get("args")
        if isinstance(args, dict):
            cmd = args.get("CommandLine") or args.get("command_line")
            if isinstance(cmd, str):
                agent = "antigravity" if requested_agent == "auto" else requested_agent
                return agent, cmd

    tool_info = payload.get("tool_info")
    if isinstance(tool_info, dict):
        cmd = tool_info.get("command_line") or tool_info.get("CommandLine") or tool_info.get("command")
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

    if requested_agent == "auto":
        effective = "antigravity" if _looks_like_antigravity_payload(payload) else "claude"
    else:
        effective = requested_agent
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
        agent = (
            "antigravity"
            if requested_agent == "antigravity"
            or (requested_agent == "auto" and _looks_like_antigravity_payload(payload))
            else "claude"
        )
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
    import shlex
    import shutil

    extra = " --block-temp-exec" if strict_temp_exec else ""
    resolved = None if use_python_module else shutil.which("skillvet")
    if not resolved:
        return f"{shlex.quote(sys.executable)} -m skillvet hook run --agent {agent}{extra}"
    return f"{shlex.quote(os.path.abspath(resolved))} hook run --agent {agent}{extra}"


def _atomic_write_json(path: Path, data: dict[str, Any], backup: bool = True) -> Path | None:
    import shutil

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
    from pathlib import Path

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
    from pathlib import Path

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


def _read_plugin_manifest_name(target_dir: Path) -> str | None:
    manifest_path = target_dir / "plugin.json"
    if not manifest_path.is_file():
        return None
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict):
        return None
    name = data.get("name")
    return name if isinstance(name, str) else None


def _has_nested_sibling_plugins(target_dir: Path) -> bool:
    """Return True if `target_dir` contains child directories that look like Antigravity plugins."""
    try:
        for child in target_dir.iterdir():
            if child.is_dir():
                if (child / "plugin.json").exists() or (child / "hooks.json").exists():
                    return True
    except OSError:
        return True
    return False


def install_antigravity_hook(
    plugin_dir: Path | None = None,
    *,
    dry_run: bool = False,
    use_python_module: bool = False,
    strict_temp_exec: bool = False,
) -> dict[str, Any]:
    """Install a standalone Antigravity PreToolUse plugin (`skillvet-guard`)."""
    from pathlib import Path

    target_dir = plugin_dir or (Path.home() / ".gemini" / "config" / "plugins" / "skillvet-guard")
    if target_dir.exists():
        if not target_dir.is_dir():
            raise ValueError(f"Refusing to overwrite non-directory path: {target_dir}")
        manifest_path = target_dir / "plugin.json"
        if manifest_path.exists():
            existing_name = _read_plugin_manifest_name(target_dir)
            if existing_name != "skillvet-guard":
                raise ValueError(
                    f"Refusing to overwrite foreign Antigravity plugin directory {target_dir} "
                    f"(plugin.json name={existing_name!r}, expected 'skillvet-guard')."
                )
        if _has_nested_sibling_plugins(target_dir):
            raise ValueError(
                f"Refusing to install into plugins parent directory {target_dir} containing sibling plugins."
            )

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
    from pathlib import Path
    import shutil

    target_dir = plugin_dir or (Path.home() / ".gemini" / "config" / "plugins" / "skillvet-guard")
    if not target_dir.exists() and not target_dir.is_symlink():
        return {"agent": "antigravity", "action": "not_installed", "path": str(target_dir)}

    if target_dir.is_symlink():
        # Unlinking a symlink never deletes target files, but still refuse foreign-named symlinks
        manifest_name = _read_plugin_manifest_name(target_dir) if target_dir.is_dir() else None
        if manifest_name is not None and manifest_name != "skillvet-guard":
            raise ValueError(
                f"Refusing to remove symlink {target_dir} pointing to foreign plugin {manifest_name!r}."
            )
        if manifest_name is None and target_dir.name != "skillvet-guard":
            raise ValueError(
                f"Refusing to remove symlink {target_dir}: not named 'skillvet-guard' and missing valid plugin.json."
            )
    elif not target_dir.is_dir():
        raise ValueError(f"Refusing to remove non-directory path: {target_dir}")
    else:
        manifest_name = _read_plugin_manifest_name(target_dir)
        if manifest_name != "skillvet-guard":
            raise ValueError(
                f"Refusing to remove {target_dir}: missing or foreign plugin.json "
                f"(found name={manifest_name!r}, expected 'skillvet-guard')."
            )
        if _has_nested_sibling_plugins(target_dir):
            raise ValueError(
                f"Refusing to remove {target_dir}: directory contains nested sibling plugins."
            )

    if not dry_run:
        if target_dir.is_symlink():
            if os.name == "nt" and target_dir.is_dir():
                os.rmdir(target_dir)
            else:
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
    from pathlib import Path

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
    a_installed = (a_dir / "hooks.json").is_file() and _read_plugin_manifest_name(a_dir) == "skillvet-guard"

    return {
        "claude": {"installed": c_installed, "path": str(c_path)},
        "antigravity": {"installed": a_installed, "path": str(a_dir)},
    }
