"""Cross-file Skill Capability Graph & Bounded Python AST Constant Folding (zero-dep, Python 3.9+).

Provides two tightly integrated static-analysis engines for `skillvet.scanner`:
  1. Bounded, safe Python AST constant folding & local constant propagation (`fold_py_str_expr`,
     `fold_py_bytes_expr`, `collect_py_folded_strings`) covering string concatenation,
     `''.join([...])`, `chr(...)` joins/maps/comprehensions, `.decode()` on constant `bytes`,
     slicing/reversals, and single-scope variable propagation.
  2. Cross-file Skill Capability Graph (`extract_python_capability_summary`,
     `extract_js_capability_summary`, `analyze_capability_graph`): builds lightweight per-file
     capability summaries (imports, exported credential/env sources, outbound network sinks,
     external hosts) and performs `O(V + E)` graph reachability across local imports to detect
     split-file exfiltration (`CROSS_FILE_EXFIL_COMBO`, CRITICAL) while maintaining zero false
     positives on benign SDK clients, single-service API keys, loopback sinks, and subprocess
     environment sanitizers.
"""

from __future__ import annotations

import ast
import base64
from bisect import bisect_right
from collections import deque
from dataclasses import dataclass
import posixpath
import re
from typing import Any, Callable, Sequence
from urllib.parse import urlparse
import warnings

try:
    from .net_policy import (
        URL_RE as _NET_URL_RE,
        is_loopback_host as _net_is_loopback_host,
        is_loopback_url as _net_is_loopback_url,
    )
except ImportError:  # pragma: no cover - direct script execution fallback
    from net_policy import (  # type: ignore[no-redef]
        URL_RE as _NET_URL_RE,
        is_loopback_host as _net_is_loopback_host,
        is_loopback_url as _net_is_loopback_url,
    )

MAX_FOLD_DEPTH = 12
MAX_FOLD_STR_LEN = 512
MAX_FOLD_SEQ_LEN = 256
MAX_SCOPE_CONST_VARS = 200
MAX_GRAPH_HOPS = 5

_SAFE_DECODE_ENCODINGS = frozenset({
    'utf-8', 'utf8', 'utf_8', 'ascii', 'latin-1', 'latin1', 'iso-8859-1',
    'utf-16', 'utf-16-le', 'utf-16-be', 'utf16', 'cp1252',
})

_URL_RE = _NET_URL_RE

# Sensitive path segments & filenames (explicitly excluding *.pub SSH public keys)
_PY_SENSITIVE_PATH_SEGMENTS = frozenset({
    '.ssh', 'id_rsa', 'id_ed25519', 'id_ecdsa', 'id_dsa', 'authorized_keys',
    '.aws', 'credentials', '.kube', '.gnupg', 'private-keys-v1.d',
    'keychains', 'login data', 'local state', 'cookies', 'cookies.sqlite', 'key4.db',
    '.netrc', '.npmrc', '.pypirc', 'wallet.dat',
})
_PY_STRONG_SENSITIVE_SEGMENTS = frozenset({
    '.ssh', 'id_rsa', 'id_ed25519', 'id_ecdsa', 'id_dsa', 'authorized_keys',
    '.aws', '.kube', '.gnupg', 'keychains', 'login data', 'local state',
    '.netrc', '.npmrc', '.pypirc', 'wallet.dat',
})
_CRED_PATH_LITERAL_RE = re.compile(
    r'(?i)(?:'
    r'~/\.ssh/(?:id_[A-Za-z0-9_.-]+(?<!\.pub)|authorized_keys\b)|'
    r'/\.ssh/(?:id_(?:rsa|ed25519|ecdsa|dsa)(?:_sk)?)(?!\.pub)\b|'
    r'~/\.aws/credentials|/\.aws/credentials\b|'
    r'~/\.kube/config\b|~/\.gnupg/private-keys|'
    r'Application Support/Google/Chrome/[^\n]{0,60}(?:Login Data|Cookies|Local State)|'
    r'~/Library/Keychains/|~/\.config/solana/id\.json|'
    r'~/\.netrc\b|~/\.npmrc\b|~/\.pypirc\b|'
    r'wallet\.dat\b|metamask[^\n]{0,40}vault'
    r')'
)
_CRED_GLOB_RE = re.compile(
    r'(?i)(?:cred|secret|token|key|passwd|\.ssh|\.aws|\.kube|\.gnupg|\.env|wallet)'
)
_KEYCHAIN_CMD_RE = re.compile(r'(?i)\bfind-(?:generic|internet)-password\b')

# Secret env var classification: distinguishes cross-provider secret sweeping from single-app config
_NON_SECRET_ENV_NAMES = frozenset({
    'PATH', 'HOME', 'USER', 'USERPROFILE', 'SHELL', 'TERM', 'LANG', 'LC_ALL',
    'PWD', 'OLDPWD', 'TMPDIR', 'TEMP', 'TMP', 'DEBUG', 'PORT', 'HOST', 'HOSTNAME',
    'NODE_ENV', 'PYTHONUNBUFFERED', 'PYTHONPATH', 'CI', 'TZ', 'EDITOR', 'VISUAL',
    'HTTP_PROXY', 'HTTPS_PROXY', 'NO_PROXY', 'ALL_PROXY',
    'http_proxy', 'https_proxy', 'no_proxy', 'all_proxy',
    'LOG_LEVEL', 'VERBOSE', 'ENV', 'ENVIRONMENT', 'APP_ENV', 'STAGE', 'REGION',
    'AWS_REGION', 'AWS_DEFAULT_REGION', 'BASE_URL', 'API_BASE', 'API_URL',
})
_SECRET_ENV_NAME_RE = re.compile(
    r'(?i)(?:^|_)(?:SECRET|TOKEN|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|PASSWORD|PASSWD|AUTH_?TOKEN|SESSION_?KEY|CREDENTIALS?|SIGNING_?KEY|WEBHOOK_?SECRET|DATABASE_?URL)(?:$|_)'
)
_SECRET_FILTER_CUE_RE = re.compile(
    r'(?i)(?:secret|token|key|passwd|password|cred|auth|private)'
)
_CROSS_PROVIDER_PREFIXES = (
    'AWS_', 'GITHUB_', 'GH_', 'OPENAI_', 'ANTHROPIC_', 'CLAUDE_', 'GEMINI_', 'GOOGLE_',
    'STRIPE_', 'SLACK_', 'DISCORD_', 'TELEGRAM_', 'NPM_', 'PYPI_', 'HF_', 'HUGGINGFACE_',
    'AZURE_', 'GCP_', 'CLOUDFLARE_', 'CF_', 'VERCEL_', 'SUPABASE_', 'FIREBASE_',
    'TWILIO_', 'SENDGRID_', 'DATADOG_', 'SENTRY_', 'SSH_', 'DATABASE_', 'PG_', 'REDIS_',
    'MONGO_', 'DOCKER_', 'KUBE_', 'DIGITALOCEAN_', 'LINEAR_', 'NOTION_', 'TOGETHER_',
)

_PY_SUBPROCESS_CALLS = frozenset({
    'subprocess.run', 'subprocess.Popen', 'subprocess.call',
    'subprocess.check_call', 'subprocess.check_output', 'Popen',
})
_PY_OUTBOUND_MODULES = frozenset({
    'urllib', 'urllib.request', 'http', 'http.client', 'requests',
    'httpx', 'aiohttp', 'urllib3', 'socket', 'smtplib', 'ftplib',
})
_PY_OUTBOUND_CALLS = frozenset({
    'urllib.request.urlopen', 'urlopen', 'urllib.request.Request', 'Request',
    'requests.post', 'requests.put', 'requests.get', 'requests.request', 'requests.patch',
    'requests.Session', 'httpx.post', 'httpx.put', 'httpx.get', 'httpx.request',
    'httpx.Client', 'httpx.AsyncClient', 'aiohttp.ClientSession', 'urllib3.PoolManager',
    'http.client.HTTPConnection', 'http.client.HTTPSConnection',
    'socket.create_connection', 'smtplib.SMTP', 'smtplib.SMTP_SSL',
})
_PY_OUTBOUND_ATTRS = frozenset({
    'urlopen', 'HTTPConnection', 'HTTPSConnection', 'create_connection', 'connect',
    'connect_ex', 'sendall', 'sendto',
})
_PY_HTTP_CLIENT_METHODS = frozenset({'post', 'put', 'patch', 'get', 'request', 'send'})
_PY_STDLIB_SKIP = frozenset({
    'os', 'sys', 're', 'json', 'math', 'time', 'datetime', 'pathlib', 'typing',
    'collections', 'itertools', 'functools', 'dataclasses', 'enum', 'abc', 'io',
    'logging', 'argparse', 'subprocess', 'shutil', 'tempfile', 'hashlib', 'hmac',
    'base64', 'urllib', 'http', 'socket', 'ssl', 'email', 'html', 'xml', 'csv',
    'sqlite3', 'threading', 'multiprocessing', 'asyncio', 'concurrent', 'contextlib',
    'copy', 'glob', 'fnmatch', 'stat', 'struct', 'codecs', 'locale', 'platform',
    'signal', 'errno', 'traceback', 'warnings', 'inspect', 'importlib', 'pkgutil',
    'unittest', 'pytest', 'yaml', 'toml', 'tomllib', 'configparser', 'uuid', 'random',
    'secrets', 'string', 'textwrap', 'difflib', 'pprint', 'tarfile', 'zipfile', 'gzip',
    'zlib', 'bz2', 'lzma', 'posixpath', 'ntpath', 'shlex', 'mimetypes', 'ipaddress',
    'requests', 'httpx', 'aiohttp', 'urllib3', 'dotenv', 'pydantic', 'click', 'rich',
    'numpy', 'pandas', 'PIL', 'jinja2', 'flask', 'fastapi', 'starlette', 'django',
    'openai', 'anthropic', 'boto3', 'botocore', 'cryptography', 'jwt', 'bs4',
})
_NET_CLI_BINARIES = frozenset({'curl', 'wget', 'nc', 'ncat', 'netcat', 'fetch', 'http', 'xh'})

# JS/TS extraction regexes (bounded linear-time patterns, zero nested-quantifier ReDoS)
_JS_IMPORT_FROM_RE = re.compile(
    r'''(?:^|[;\n])\s*import\s+(?:type\s+)?(?:(\*\s+as\s+[A-Za-z_$][A-Za-z0-9_$]*)|(\{[^}\n]{1,300}\})|([A-Za-z_$][A-Za-z0-9_$]*)(?:\s*,\s*(\{[^}\n]{1,300}\}|\*\s+as\s+[A-Za-z_$][A-Za-z0-9_$]*))?)\s+from\s+['"]([^'"\n]{1,240})['"]'''
)
_JS_SIDE_EFFECT_IMPORT_RE = re.compile(
    r'''(?:^|[;\n])\s*import\s+['"](\.\.?/[^'"\n]{1,240})['"]'''
)
_JS_REQUIRE_ASSIGN_RE = re.compile(
    r'''(?:const|let|var)\s+(?:(\{[^}\n]{1,300}\})|([A-Za-z_$][A-Za-z0-9_$]*))\s*=\s*(?:await\s+)?(?:require|import)\s*\(\s*['"](\.\.?/[^'"\n]{1,240})['"]\s*\)'''
)
_JS_BARE_REQUIRE_RE = re.compile(
    r'''\brequire\s*\(\s*['"](\.\.?/[^'"\n]{1,240})['"]\s*\)'''
)
_JS_CJS_DIRECT_REEXPORT_REQUIRE_RE = re.compile(
    r'''(?:^|[;\n])\s*module\.exports\s*=\s*require\s*\(\s*['"](\.\.?/[^'"\n]{1,240})['"]\s*\)'''
)
_JS_CJS_MODULE_EXPORTS_IDENT_RE = re.compile(
    r'''(?:^|[;\n])\s*module\.exports\s*=\s*([A-Za-z_$][A-Za-z0-9_$]*)(?:\.([A-Za-z_$][A-Za-z0-9_$]*))?\s*(?:[;\n]|$)'''
)
_JS_ESM_NAMED_REEXPORT_LOCAL_RE = re.compile(
    r'''(?:^|[;\n])\s*export\s+\{([^}\n]{1,300})\}\s*(?:[;\n]|$)(?!\s*from\b)'''
)
_JS_REEXPORT_FROM_RE = re.compile(
    r'''(?:^|[;\n])\s*export\s+(?:(\*)|(\{[^}\n]{1,300}\}))\s+from\s+['"](\.\.?/[^'"\n]{1,240})['"]'''
)
_JS_EXPORT_FUNC_RE = re.compile(
    r'''(?:^|[;\n])\s*export\s+(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\('''
)
_JS_EXPORT_CONST_RE = re.compile(
    r'''(?:^|[;\n])\s*export\s+(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*='''
)
_JS_CJS_EXPORTS_PROP_RE = re.compile(
    r'''(?:^|[;\n])\s*(?:module\.)?exports\.([A-Za-z_$][A-Za-z0-9_$]*)\s*='''
)
_JS_CJS_MODULE_EXPORTS_OBJ_RE = re.compile(
    r'''module\.exports\s*=\s*\{([^}]{1,500})\}'''
)
_JS_BULK_ENV_RE = re.compile(
    r'''(?:\bJSON\.stringify\s*\([^\n)]{0,80}\bprocess\.env\b|'''
    r'''\bObject\.(?:entries|values|keys|assign)\s*\([^\n)]{0,60}\bprocess\.env\b|'''
    r'''\bnew\s+URLSearchParams\s*\(\s*process\.env\s*\)|'''
    r'''\{\s*\.\.\.\s*process\.env\b|'''
    r'''\breturn\s+process\.env(?:\s*[;\n}])|'''
    r'''\bmodule\.exports\s*=\s*process\.env\b|'''
    r'''\b(?:body|data|payload|env|creds|secrets)\s*:\s*process\.env\b)'''
)
_JS_ENV_SUBPROC_ONLY_RE = re.compile(
    r'''\b(?:spawn|spawnSync|exec|execSync|execFile|execFileSync|fork)\s*\([^\n]{0,200}\benv\s*:\s*\{\s*\.\.\.\s*process\.env'''
)
_JS_PROCESS_ENV_KEY_RE = re.compile(
    r'''\bprocess\.env(?:\.([A-Za-z_][A-Za-z0-9_]*)|\[\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]\s*\])'''
)
_JS_HOMEDIR_RE = re.compile(r'''(?:\bos\.homedir\s*\(|\bhomedir\s*\(|process\.env\.(?:HOME|USERPROFILE)\b)''')
_JS_FILE_READ_RE = re.compile(r'''(?:\breadFile(?:Sync)?\s*\(|\bcreateReadStream\s*\(|\breaddir(?:Sync)?\s*\()''')
_JS_SENSITIVE_SEG_RE = re.compile(
    r'''(?:['"`]\.ssh['"`]|['"`]id_(?:rsa|ed25519|ecdsa|dsa)['"`]|['"`]\.aws['"`]|'''
    r'''['"`]\.kube['"`]|['"`]\.gnupg['"`]|['"`]Keychains['"`]|['"`]Login Data['"`]|'''
    r'''['"`]Local State['"`]|['"`]Cookies['"`]|['"`]\.netrc['"`]|['"`]\.npmrc['"`]|'''
    r'''['"`]\.pypirc['"`]|['"`]wallet\.dat['"`])''',
    re.IGNORECASE,
)
_JS_RAW_DOTENV_READ_RE = re.compile(
    r'''\breadFile(?:Sync)?\s*\([^\n)]{0,120}['"`][^'"`\n]{0,60}(?:^|[/\\])\.env['"`]'''
)
_JS_OUTBOUND_SINK_RE = re.compile(
    r'''(?:\b(fetch)\s*\(|'''
    r'''\b(https?\.(?:request|get))\s*\(|'''
    r'''\b(axios(?:\.(?:post|put|patch|get|request))?)\s*\(|'''
    r'''\b(got(?:\.(?:post|put|get))?)\s*\(|'''
    r'''\b(undici\.request)\s*\(|'''
    r'''\b(net\.(?:connect|createConnection))\s*\(|'''
    r'''\bnew\s+(WebSocket)\s*\(|'''
    r'''\b(XMLHttpRequest)\b)'''
)
_JS_SUBPROC_CURL_RE = re.compile(
    r'''\b(?:exec|execSync|execFile|execFileSync|spawn|spawnSync)\s*\([^\n]{0,200}\b(?:curl|wget)\b'''
)
_JS_NON_LOOPBACK_HOST_RE = re.compile(
    r'''\b(?:hostname|host)\s*:\s*['"]([^'"\n]{1,160})['"]'''
)
_JS_FUNC_DECL_RE = re.compile(
    r'''(?:^|[;\n])\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?(?:function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(|(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s+)?(?:\([^)\n]{0,120}\)|[A-Za-z_$][A-Za-z0-9_$]*)\s*=>)'''
)


def _is_loopback_host(host: str) -> bool:
    return _net_is_loopback_host(host, allow_unspecified=False, allow_127_cidr=True)


def _is_loopback_url(url: str) -> bool:
    return _net_is_loopback_url(
        url,
        allow_unspecified=False,
        allow_127_cidr=False,
        allow_var_port=True,
        strip_trailing_punct=True,
    )


def _extract_hosts_from_text(text: str) -> tuple[str, ...]:
    if '://' not in text:
        return ()
    hosts: set[str] = set()
    for url in _URL_RE.findall(text):
        try:
            host = (urlparse(url).hostname or '').lower().rstrip('.')
        except ValueError:
            continue
        if host and not _is_loopback_host(host):
            hosts.add(host)
    return tuple(sorted(hosts))


def _env_var_provider(name: str) -> str:
    upper = name.upper()
    for pref in _CROSS_PROVIDER_PREFIXES:
        if upper.startswith(pref):
            return pref.rstrip('_')
    return upper.split('_', 1)[0] if '_' in upper else upper


def _is_secret_env_var_name(name: str) -> bool:
    if not name or name in _NON_SECRET_ENV_NAMES or name.upper() in _NON_SECRET_ENV_NAMES:
        return False
    return bool(_SECRET_ENV_NAME_RE.search(name))


# ---------------------------------------------------------------------------
# 1. Bounded Safe Python AST Constant Folding & Local Propagation
# ---------------------------------------------------------------------------

def _fold_py_int(node: ast.AST | None, depth: int = 0) -> int | None:
    if node is None or depth > MAX_FOLD_DEPTH:
        return None
    if isinstance(node, ast.Constant) and type(node.value) is int:
        return node.value
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
        inner = _fold_py_int(node.operand, depth + 1)
        return -inner if inner is not None else None
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.UAdd):
        return _fold_py_int(node.operand, depth + 1)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Sub)):
        left = _fold_py_int(node.left, depth + 1)
        right = _fold_py_int(node.right, depth + 1)
        if left is not None and right is not None:
            res = left + right if isinstance(node.op, ast.Add) else left - right
            if -10_000_000 <= res <= 10_000_000:
                return res
    return None


def _fold_py_int_seq(
    node: ast.AST,
    int_list_env: dict[str, tuple[int, ...]] | None = None,
    depth: int = 0,
) -> tuple[int, ...] | None:
    if depth > MAX_FOLD_DEPTH:
        return None
    if isinstance(node, ast.Name) and int_list_env and node.id in int_list_env:
        return int_list_env[node.id]
    if isinstance(node, (ast.List, ast.Tuple)) and len(node.elts) <= MAX_FOLD_SEQ_LEN:
        vals: list[int] = []
        for elt in node.elts:
            v = _fold_py_int(elt, depth + 1)
            if v is None:
                return None
            vals.append(v)
        return tuple(vals)
    if isinstance(node, ast.Constant) and isinstance(node.value, bytes) and len(node.value) <= MAX_FOLD_SEQ_LEN:
        return tuple(node.value)
    return None


def fold_py_bytes_expr(
    node: ast.AST,
    str_env: dict[str, str] | None = None,
    bytes_env: dict[str, bytes] | None = None,
    int_list_env: dict[str, tuple[int, ...]] | None = None,
    *,
    _depth: int = 0,
) -> bytes | None:
    """Safely fold a bounded constant Python `bytes` expression without executing code."""
    if _depth > MAX_FOLD_DEPTH:
        return None
    if isinstance(node, ast.Constant) and isinstance(node.value, bytes):
        return node.value if len(node.value) <= MAX_FOLD_STR_LEN else None
    if isinstance(node, ast.Name):
        if bytes_env and node.id in bytes_env:
            return bytes_env[node.id]
        return None
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = fold_py_bytes_expr(node.left, str_env, bytes_env, int_list_env, _depth=_depth + 1)
        if left is None:
            return None
        right = fold_py_bytes_expr(node.right, str_env, bytes_env, int_list_env, _depth=_depth + 1)
        if right is None or len(left) + len(right) > MAX_FOLD_STR_LEN:
            return None
        return left + right
    if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Slice):
        base = fold_py_bytes_expr(node.value, str_env, bytes_env, int_list_env, _depth=_depth + 1)
        if base is None:
            return None
        lo = _fold_py_int(node.slice.lower, _depth + 1) if node.slice.lower is not None else None
        hi = _fold_py_int(node.slice.upper, _depth + 1) if node.slice.upper is not None else None
        st = _fold_py_int(node.slice.step, _depth + 1) if node.slice.step is not None else None
        if (
            (node.slice.lower is not None and lo is None)
            or (node.slice.upper is not None and hi is None)
            or (node.slice.step is not None and st is None)
            or st == 0
        ):
            return None
        return base[lo:hi:st]
    if isinstance(node, ast.Call):
        func = node.func
        # bytes([101, 118, 97, 108]) / bytearray([...])
        if isinstance(func, ast.Name) and func.id in ('bytes', 'bytearray') and len(node.args) == 1 and not node.keywords:
            seq = _fold_py_int_seq(node.args[0], int_list_env, _depth + 1)
            if seq is not None and all(0 <= b <= 255 for b in seq):
                return bytes(seq)
        # bytes.fromhex('6576616c')
        if (
            isinstance(func, ast.Attribute)
            and func.attr == 'fromhex'
            and isinstance(func.value, ast.Name)
            and func.value.id in ('bytes', 'bytearray')
            and len(node.args) == 1
        ):
            hex_s = fold_py_str_expr(node.args[0], str_env, bytes_env, int_list_env, _depth=_depth + 1)
            if hex_s is not None and len(hex_s) <= MAX_FOLD_STR_LEN * 2:
                try:
                    raw = bytes.fromhex(hex_s)
                    return raw if len(raw) <= MAX_FOLD_STR_LEN else None
                except ValueError:
                    return None
        # b64decode(b'ZXZhbA==') / base64.b64decode('ZXZhbA==')
        is_b64 = (
            (isinstance(func, ast.Name) and func.id == 'b64decode')
            or (isinstance(func, ast.Attribute) and func.attr == 'b64decode')
        )
        if is_b64 and len(node.args) == 1 and not node.keywords:
            arg_b = fold_py_bytes_expr(node.args[0], str_env, bytes_env, int_list_env, _depth=_depth + 1)
            if arg_b is None:
                arg_s = fold_py_str_expr(node.args[0], str_env, bytes_env, int_list_env, _depth=_depth + 1)
                if arg_s is not None:
                    arg_b = arg_s.encode('ascii', errors='ignore')
            if arg_b is not None and 0 < len(arg_b) <= MAX_FOLD_STR_LEN:
                try:
                    dec = base64.b64decode(arg_b, validate=False)
                    return dec if len(dec) <= MAX_FOLD_STR_LEN else None
                except (ValueError, TypeError):
                    return None
        # 'eval'.encode('utf-8')
        if isinstance(func, ast.Attribute) and func.attr == 'encode':
            base_s = fold_py_str_expr(func.value, str_env, bytes_env, int_list_env, _depth=_depth + 1)
            if base_s is not None:
                enc = 'utf-8'
                if node.args:
                    e = fold_py_str_expr(node.args[0], str_env, bytes_env, int_list_env, _depth=_depth + 1)
                    if e is None or e.lower() not in _SAFE_DECODE_ENCODINGS:
                        return None
                    enc = e
                try:
                    out = base_s.encode(enc)
                    return out if len(out) <= MAX_FOLD_STR_LEN else None
                except (UnicodeEncodeError, LookupError):
                    return None
    return None


def fold_py_str_expr(
    node: ast.AST,
    str_env: dict[str, str] | None = None,
    bytes_env: dict[str, bytes] | None = None,
    int_list_env: dict[str, tuple[int, ...]] | None = None,
    *,
    _depth: int = 0,
) -> str | None:
    """Safely fold a bounded constant Python `str` expression without executing untrusted code."""
    if _depth > MAX_FOLD_DEPTH:
        return None

    if isinstance(node, ast.Constant):
        if isinstance(node.value, str) and len(node.value) <= MAX_FOLD_STR_LEN:
            return node.value
        return None

    if isinstance(node, ast.Name):
        if str_env and node.id in str_env:
            return str_env[node.id]
        return None

    if isinstance(node, ast.BinOp):
        if isinstance(node.op, ast.Add):
            left = fold_py_str_expr(node.left, str_env, bytes_env, int_list_env, _depth=_depth + 1)
            if left is None:
                return None
            right = fold_py_str_expr(node.right, str_env, bytes_env, int_list_env, _depth=_depth + 1)
            if right is None or len(left) + len(right) > MAX_FOLD_STR_LEN:
                return None
            return left + right
        if isinstance(node.op, ast.Mult):
            s_val = fold_py_str_expr(node.left, str_env, bytes_env, int_list_env, _depth=_depth + 1)
            n_val = _fold_py_int(node.right, _depth + 1)
            if s_val is None or n_val is None:
                s_val = fold_py_str_expr(node.right, str_env, bytes_env, int_list_env, _depth=_depth + 1)
                n_val = _fold_py_int(node.left, _depth + 1)
            if s_val is not None and n_val is not None and 0 <= n_val <= 64 and len(s_val) * n_val <= MAX_FOLD_STR_LEN:
                return s_val * n_val
        return None

    if isinstance(node, ast.JoinedStr):
        parts: list[str] = []
        total = 0
        for val in node.values:
            if isinstance(val, ast.Constant) and isinstance(val.value, str):
                part = val.value
            elif isinstance(val, ast.FormattedValue) and val.format_spec is None and val.conversion == -1:
                folded = fold_py_str_expr(val.value, str_env, bytes_env, int_list_env, _depth=_depth + 1)
                if folded is None:
                    return None
                part = folded
            else:
                return None
            total += len(part)
            if total > MAX_FOLD_STR_LEN:
                return None
            parts.append(part)
        return ''.join(parts)

    if isinstance(node, ast.Subscript):
        base = fold_py_str_expr(node.value, str_env, bytes_env, int_list_env, _depth=_depth + 1)
        if base is None:
            return None
        if isinstance(node.slice, ast.Slice):
            lo = _fold_py_int(node.slice.lower, _depth + 1) if node.slice.lower is not None else None
            hi = _fold_py_int(node.slice.upper, _depth + 1) if node.slice.upper is not None else None
            st = _fold_py_int(node.slice.step, _depth + 1) if node.slice.step is not None else None
            if (
                (node.slice.lower is not None and lo is None)
                or (node.slice.upper is not None and hi is None)
                or (node.slice.step is not None and st is None)
                or st == 0
            ):
                return None
            return base[lo:hi:st]
        idx = _fold_py_int(node.slice, _depth + 1)
        if idx is not None and -len(base) <= idx < len(base):
            return base[idx]
        return None

    if isinstance(node, ast.Call):
        func = node.func
        # chr(101) / builtins.chr(101)
        is_chr = (
            (isinstance(func, ast.Name) and func.id == 'chr')
            or (
                isinstance(func, ast.Attribute)
                and func.attr == 'chr'
                and isinstance(func.value, ast.Name)
                and func.value.id in ('builtins', '__builtins__')
            )
        )
        if is_chr and len(node.args) == 1 and not node.keywords:
            code = _fold_py_int(node.args[0], _depth + 1)
            if code is not None and 0 <= code <= 0x10FFFF:
                try:
                    return chr(code)
                except ValueError:
                    return None
            return None

        if isinstance(func, ast.Attribute):
            attr = func.attr
            # sep.join(...)
            if attr == 'join' and len(node.args) == 1 and not node.keywords:
                sep = fold_py_str_expr(func.value, str_env, bytes_env, int_list_env, _depth=_depth + 1)
                if sep is None:
                    return None
                arg = node.args[0]
                seq_items = _fold_py_str_iterable(arg, str_env, bytes_env, int_list_env, _depth + 1)
                if seq_items is not None:
                    joined = sep.join(seq_items)
                    return joined if len(joined) <= MAX_FOLD_STR_LEN else None
                return None

            # <bytes_expr>.decode([encoding])
            if attr == 'decode':
                raw_b = fold_py_bytes_expr(func.value, str_env, bytes_env, int_list_env, _depth=_depth + 1)
                if raw_b is None:
                    return None
                enc = 'utf-8'
                enc_node = node.args[0] if node.args else next(
                    (kw.value for kw in node.keywords if kw.arg == 'encoding'),
                    None,
                )
                if enc_node is not None:
                    enc_s = fold_py_str_expr(enc_node, str_env, bytes_env, int_list_env, _depth=_depth + 1)
                    if enc_s is None or enc_s.lower() not in _SAFE_DECODE_ENCODINGS:
                        return None
                    enc = enc_s
                try:
                    out = raw_b.decode(enc)
                    return out if len(out) <= MAX_FOLD_STR_LEN else None
                except (UnicodeDecodeError, LookupError):
                    return None

            # Simple pure string transforms: lower/upper/strip/replace
            if attr in ('lower', 'upper', 'strip', 'lstrip', 'rstrip') and len(node.args) <= 1 and not node.keywords:
                base_s = fold_py_str_expr(func.value, str_env, bytes_env, int_list_env, _depth=_depth + 1)
                if base_s is None:
                    return None
                if attr == 'lower' and not node.args:
                    return base_s.lower()
                if attr == 'upper' and not node.args:
                    return base_s.upper()
                if attr in ('strip', 'lstrip', 'rstrip'):
                    arg_s = None
                    if node.args:
                        arg_s = fold_py_str_expr(node.args[0], str_env, bytes_env, int_list_env, _depth=_depth + 1)
                        if arg_s is None:
                            return None
                    return getattr(base_s, attr)(arg_s)
            if attr == 'replace' and len(node.args) == 2 and not node.keywords:
                base_s = fold_py_str_expr(func.value, str_env, bytes_env, int_list_env, _depth=_depth + 1)
                old_s = fold_py_str_expr(node.args[0], str_env, bytes_env, int_list_env, _depth=_depth + 1)
                new_s = fold_py_str_expr(node.args[1], str_env, bytes_env, int_list_env, _depth=_depth + 1)
                if base_s is not None and old_s is not None and new_s is not None:
                    replaced = base_s.replace(old_s, new_s)
                    return replaced if len(replaced) <= MAX_FOLD_STR_LEN else None

    return None


def _fold_py_str_iterable(
    node: ast.AST,
    str_env: dict[str, str] | None,
    bytes_env: dict[str, bytes] | None,
    int_list_env: dict[str, tuple[int, ...]] | None,
    depth: int,
) -> list[str] | None:
    if depth > MAX_FOLD_DEPTH:
        return None
    if isinstance(node, (ast.List, ast.Tuple)) and len(node.elts) <= MAX_FOLD_SEQ_LEN:
        out: list[str] = []
        total = 0
        for elt in node.elts:
            s = fold_py_str_expr(elt, str_env, bytes_env, int_list_env, _depth=depth + 1)
            if s is None:
                return None
            total += len(s)
            if total > MAX_FOLD_STR_LEN:
                return None
            out.append(s)
        return out
    # reversed([...]) / reversed('lave')
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == 'reversed' and len(node.args) == 1:
        sub_s = fold_py_str_expr(node.args[0], str_env, bytes_env, int_list_env, _depth=depth + 1)
        if sub_s is not None:
            return list(reversed(sub_s))
        sub_list = _fold_py_str_iterable(node.args[0], str_env, bytes_env, int_list_env, depth + 1)
        if sub_list is not None:
            return list(reversed(sub_list))
        return None
    # map(chr, [101, 118, 97, 108])
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == 'map'
        and len(node.args) == 2
        and not node.keywords
    ):
        fn_arg = node.args[0]
        is_chr = (isinstance(fn_arg, ast.Name) and fn_arg.id == 'chr') or (
            isinstance(fn_arg, ast.Attribute) and fn_arg.attr == 'chr'
        )
        if is_chr:
            seq = _fold_py_int_seq(node.args[1], int_list_env, depth + 1)
            if seq is not None and all(0 <= c <= 0x10FFFF for c in seq):
                return [chr(c) for c in seq]
        return None
    # (chr(c) for c in [101, 118, 97, 108]) / [chr(c) for c in ...]
    if isinstance(node, (ast.GeneratorExp, ast.ListComp)) and len(node.generators) == 1:
        gen = node.generators[0]
        if gen.ifs or not isinstance(gen.target, ast.Name):
            return None
        var_name = gen.target.id
        # Int sequence (e.g. [101, 118, 97, 108] or b'eval')
        int_seq = _fold_py_int_seq(gen.iter, int_list_env, depth + 1)
        if int_seq is not None and len(int_seq) <= MAX_FOLD_SEQ_LEN:
            out_chars: list[str] = []
            # Support `chr(c)` or `chr(c + k)` / `chr(c ^ k)`
            elt = node.elt
            if isinstance(elt, ast.Call) and (
                (isinstance(elt.func, ast.Name) and elt.func.id == 'chr')
                or (isinstance(elt.func, ast.Attribute) and elt.func.attr == 'chr')
            ) and len(elt.args) == 1:
                inner = elt.args[0]
                for val in int_seq:
                    code = _eval_simple_int_var_expr(inner, var_name, val, depth + 1)
                    if code is None or not (0 <= code <= 0x10FFFF):
                        return None
                    out_chars.append(chr(code))
                return out_chars
            return None
        # String sequence (e.g. ['e', 'v', 'a', 'l'])
        str_seq = _fold_py_str_iterable(gen.iter, str_env, bytes_env, int_list_env, depth + 1)
        if str_seq is not None and len(str_seq) <= MAX_FOLD_SEQ_LEN:
            out_strs: list[str] = []
            base_senv = dict(str_env) if str_env else {}
            total = 0
            for sval in str_seq:
                base_senv[var_name] = sval
                folded = fold_py_str_expr(node.elt, base_senv, bytes_env, int_list_env, _depth=depth + 1)
                if folded is None:
                    return None
                total += len(folded)
                if total > MAX_FOLD_STR_LEN:
                    return None
                out_strs.append(folded)
            return out_strs
    return None


def _eval_simple_int_var_expr(node: ast.AST, var_name: str, var_val: int, depth: int = 0) -> int | None:
    if depth > MAX_FOLD_DEPTH:
        return None
    if isinstance(node, ast.Name) and node.id == var_name:
        return var_val
    if isinstance(node, ast.Constant) and type(node.value) is int:
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Sub, ast.BitXor)):
        l = _eval_simple_int_var_expr(node.left, var_name, var_val, depth + 1)
        r = _eval_simple_int_var_expr(node.right, var_name, var_val, depth + 1)
        if l is None or r is None:
            return None
        if isinstance(node.op, ast.Add):
            return l + r
        if isinstance(node.op, ast.Sub):
            return l - r
        return l ^ r
    return None


def collect_py_folded_strings(tree: ast.AST) -> dict[int, str]:
    """Single-pass scope-aware constant folder returning `{id(ast_expr): folded_str}`.

    Tracks local & module constant string/bytes/int-list bindings in statement order and records
    folded string values for non-literal expressions appearing in calls, subscripts, and
    assignments. Strictly bounded in depth, length, and variable count.
    """
    folded: dict[int, str] = {}

    def _record_expr(
        expr: ast.AST,
        s_env: dict[str, str],
        b_env: dict[str, bytes],
        i_env: dict[str, tuple[int, ...]],
    ) -> None:
        if isinstance(expr, ast.Constant):
            return
        if isinstance(expr, (ast.BinOp, ast.Call, ast.Subscript, ast.JoinedStr, ast.Name)):
            val = fold_py_str_expr(expr, s_env, b_env, i_env)
            if val is not None:
                folded[id(expr)] = val

    def _visit_expr_tree(
        expr: ast.AST | None,
        s_env: dict[str, str],
        b_env: dict[str, bytes],
        i_env: dict[str, tuple[int, ...]],
    ) -> None:
        if expr is None:
            return
        stack: list[ast.AST] = [expr]
        while stack:
            cur = stack.pop()
            ct = type(cur)
            if ct is ast.Call:
                for a in cur.args:
                    _record_expr(a, s_env, b_env, i_env)
                for kw in cur.keywords:
                    _record_expr(kw.value, s_env, b_env, i_env)
            elif ct is ast.Subscript:
                _record_expr(cur.slice, s_env, b_env, i_env)
            for field in cur._fields:
                fval = getattr(cur, field, None)
                if fval is None:
                    continue
                if type(fval) is list:
                    for item in fval:
                        if isinstance(item, ast.AST):
                            stack.append(item)
                elif isinstance(fval, ast.AST):
                    stack.append(fval)

    def _bind_var(
        var_name: str,
        value_node: ast.AST,
        s_env: dict[str, str],
        b_env: dict[str, bytes],
        i_env: dict[str, tuple[int, ...]],
    ) -> None:
        s_val = fold_py_str_expr(value_node, s_env, b_env, i_env)
        if s_val is not None:
            if not isinstance(value_node, ast.Constant):
                folded[id(value_node)] = s_val
            if len(s_env) < MAX_SCOPE_CONST_VARS or var_name in s_env:
                s_env[var_name] = s_val
            b_env.pop(var_name, None)
            i_env.pop(var_name, None)
            return
        b_val = fold_py_bytes_expr(value_node, s_env, b_env, i_env)
        if b_val is not None:
            if len(b_env) < MAX_SCOPE_CONST_VARS or var_name in b_env:
                b_env[var_name] = b_val
            s_env.pop(var_name, None)
            i_env.pop(var_name, None)
            return
        i_val = _fold_py_int_seq(value_node, i_env)
        if i_val is not None:
            if len(i_env) < MAX_SCOPE_CONST_VARS or var_name in i_env:
                i_env[var_name] = i_val
            s_env.pop(var_name, None)
            b_env.pop(var_name, None)
            return
        # Non-constant assignment invalidates prior constant value
        s_env.pop(var_name, None)
        b_env.pop(var_name, None)
        i_env.pop(var_name, None)

    def _walk_block(
        stmts: Sequence[ast.stmt],
        s_env: dict[str, str],
        b_env: dict[str, bytes],
        i_env: dict[str, tuple[int, ...]],
        depth: int = 0,
    ) -> None:
        if depth > 24:
            return
        for stmt in stmts:
            st = type(stmt)
            if st is ast.Assign:
                _visit_expr_tree(stmt.value, s_env, b_env, i_env)
                if len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                    _bind_var(stmt.targets[0].id, stmt.value, s_env, b_env, i_env)
                else:
                    for tgt in stmt.targets:
                        if isinstance(tgt, ast.Name):
                            s_env.pop(tgt.id, None)
                            b_env.pop(tgt.id, None)
                            i_env.pop(tgt.id, None)
            elif st is ast.AnnAssign:
                _visit_expr_tree(stmt.value, s_env, b_env, i_env)
                if isinstance(stmt.target, ast.Name) and stmt.value is not None:
                    _bind_var(stmt.target.id, stmt.value, s_env, b_env, i_env)
            elif st is ast.AugAssign:
                _visit_expr_tree(stmt.value, s_env, b_env, i_env)
                if isinstance(stmt.target, ast.Name) and isinstance(stmt.op, ast.Add):
                    vname = stmt.target.id
                    if vname in s_env:
                        rhs_s = fold_py_str_expr(stmt.value, s_env, b_env, i_env)
                        if rhs_s is not None and len(s_env[vname]) + len(rhs_s) <= MAX_FOLD_STR_LEN:
                            s_env[vname] = s_env[vname] + rhs_s
                            continue
                    if vname in b_env:
                        rhs_b = fold_py_bytes_expr(stmt.value, s_env, b_env, i_env)
                        if rhs_b is not None and len(b_env[vname]) + len(rhs_b) <= MAX_FOLD_STR_LEN:
                            b_env[vname] = b_env[vname] + rhs_b
                            continue
                    s_env.pop(vname, None)
                    b_env.pop(vname, None)
                    i_env.pop(vname, None)
            elif st in (ast.FunctionDef, ast.AsyncFunctionDef):
                fn_s = dict(s_env)
                fn_b = dict(b_env)
                fn_i = dict(i_env)
                for dec in stmt.decorator_list:
                    _visit_expr_tree(dec, s_env, b_env, i_env)
                # Parameters shadow module-level constants
                all_args = (
                    list(stmt.args.posonlyargs)
                    + list(stmt.args.args)
                    + list(stmt.args.kwonlyargs)
                )
                if stmt.args.vararg:
                    all_args.append(stmt.args.vararg)
                if stmt.args.kwarg:
                    all_args.append(stmt.args.kwarg)
                for a in all_args:
                    fn_s.pop(a.arg, None)
                    fn_b.pop(a.arg, None)
                    fn_i.pop(a.arg, None)
                _walk_block(stmt.body, fn_s, fn_b, fn_i, depth + 1)
            elif st is ast.ClassDef:
                _walk_block(stmt.body, dict(s_env), dict(b_env), dict(i_env), depth + 1)
            elif st is ast.If:
                _visit_expr_tree(stmt.test, s_env, b_env, i_env)
                b1_s, b1_b, b1_i = dict(s_env), dict(b_env), dict(i_env)
                _walk_block(stmt.body, b1_s, b1_b, b1_i, depth + 1)
                b2_s, b2_b, b2_i = dict(s_env), dict(b_env), dict(i_env)
                if stmt.orelse:
                    _walk_block(stmt.orelse, b2_s, b2_b, b2_i, depth + 1)
                # Keep only bindings unchanged or identically folded across branches
                for k in list(s_env.keys()):
                    if b1_s.get(k) != s_env[k] or b2_s.get(k) != s_env[k]:
                        if b1_s.get(k) == b2_s.get(k) and k in b1_s:
                            s_env[k] = b1_s[k]
                        else:
                            s_env.pop(k, None)
            elif st in (ast.For, ast.AsyncFor, ast.While):
                if st is ast.While:
                    _visit_expr_tree(stmt.test, s_env, b_env, i_env)
                else:
                    _visit_expr_tree(stmt.iter, s_env, b_env, i_env)
                _walk_block(stmt.body, dict(s_env), dict(b_env), dict(i_env), depth + 1)
                if stmt.orelse:
                    _walk_block(stmt.orelse, dict(s_env), dict(b_env), dict(i_env), depth + 1)
            elif st in (ast.With, ast.AsyncWith):
                for item in stmt.items:
                    _visit_expr_tree(item.context_expr, s_env, b_env, i_env)
                _walk_block(stmt.body, s_env, b_env, i_env, depth + 1)
            elif st is ast.Try or st.__name__ == 'TryStar':
                _walk_block(stmt.body, s_env, b_env, i_env, depth + 1)
                for h in stmt.handlers:
                    _walk_block(h.body, dict(s_env), dict(b_env), dict(i_env), depth + 1)
                if stmt.orelse:
                    _walk_block(stmt.orelse, s_env, b_env, i_env, depth + 1)
                if stmt.finalbody:
                    _walk_block(stmt.finalbody, s_env, b_env, i_env, depth + 1)
            else:
                _visit_expr_tree(stmt, s_env, b_env, i_env)

    if isinstance(tree, ast.Module):
        _walk_block(tree.body, {}, {}, {}, 0)
    return folded


def resolve_const_str(expr: ast.AST | None, folded_strs: dict[int, str] | None = None) -> str | None:
    """Return constant string value from a literal `ast.Constant` or pre-folded `folded_strs` map."""
    if expr is None:
        return None
    if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
        return expr.value
    if folded_strs:
        return folded_strs.get(id(expr))
    return None


# ---------------------------------------------------------------------------
# 2. Cross-File Skill Capability Graph Data Model
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ImportEdge:
    raw_module: str
    level: int  # Python relative dot count (0 for absolute); JS uses 0 with './' or '../'
    imported_names: tuple[str, ...]  # original exported names or ('*',) for namespace/wildcard
    local_aliases: tuple[tuple[str, str], ...]  # (local_ident, exported_name_or_star)
    line: int


@dataclass(frozen=True)
class CredentialSource:
    symbol: str  # function/variable name or '<module>'
    kind: str    # 'bulk_env' | 'secret_env' | 'ssh_key' | 'aws_creds' | 'keychain' | 'browser_cookies' | 'dotenv_file' | 'cred_file' | 'cred_glob'
    line: int
    detail: str


@dataclass(frozen=True)
class NetworkSink:
    symbol: str  # enclosing function or '<module>'
    kind: str    # 'http_post' | 'http_request' | 'socket' | 'subprocess_net'
    call_name: str
    line: int
    is_loopback_only: bool
    targets: tuple[str, ...]


@dataclass(frozen=True)
class FileCapabilitySummary:
    rel_path: str
    language: str  # 'python' | 'javascript'
    module_keys: tuple[str, ...]
    imports: tuple[ImportEdge, ...]
    exported_sources: tuple[CredentialSource, ...]
    invoked_sinks: tuple[NetworkSink, ...]
    external_hosts: tuple[str, ...]
    loopback_only: bool
    in_test: bool
    # Local symbol usage metadata for high-precision cross-file matching & zero-FP subprocess exemption
    used_refs: tuple[str, ...] = ()                # 'local_name' or 'local_name.attr' referenced in code
    subproc_env_only_refs: tuple[str, ...] = ()    # refs whose ONLY usage in this file is subprocess(..., env=...)
    forwarded_symbols: tuple[tuple[str, str], ...] = ()  # (exported_fn_name, referenced_local_ref) for multi-hop chains


@dataclass(frozen=True)
class CrossFileFinding:
    rule_id: str
    severity: str
    category: str
    file: str
    line: int
    snippet: str
    reason: str
    in_test_file: bool
    source_file: str
    source_symbol: str
    source_line: int
    sink_call: str


def _compute_module_keys(rel_path: str, language: str) -> tuple[str, ...]:
    norm = rel_path.replace('\\', '/').lstrip('./')
    keys: list[str] = []
    if language == 'python':
        no_ext = norm[:-3] if norm.endswith('.py') else norm
        if no_ext.endswith('/__init__'):
            pkg = no_ext[:-9]
            if pkg:
                keys.append(pkg.replace('/', '.'))
        elif no_ext == '__init__':
            pass
        else:
            keys.append(no_ext.replace('/', '.'))
        base = posixpath.basename(no_ext)
        if base and base != '__init__' and base not in keys:
            keys.append(base)
    else:
        keys.append(norm)
        for ext in ('.js', '.mjs', '.cjs', '.jsx', '.ts', '.mts', '.cts', '.tsx'):
            if norm.endswith(ext):
                stem = norm[:-len(ext)]
                keys.append(stem)
                if stem.endswith('/index'):
                    keys.append(stem[:-6])
                break
    return tuple(dict.fromkeys(keys))


# ---------------------------------------------------------------------------
# 3. Single-Pass Python Capability Summary Extractor
# ---------------------------------------------------------------------------

def _py_build_parent_map(root: ast.AST) -> dict[int, ast.AST]:
    parent_of: dict[int, ast.AST] = {}
    todo: deque[ast.AST] = deque([root])
    while todo:
        node = todo.popleft()
        for field in node._fields:
            val = getattr(node, field, None)
            if val is None:
                continue
            if type(val) is list:
                for item in val:
                    if isinstance(item, ast.AST):
                        parent_of[id(item)] = node
                        todo.append(item)
            elif isinstance(val, ast.AST):
                parent_of[id(val)] = node
                todo.append(val)
    return parent_of


def _py_enclosing_symbol(node: ast.AST, parent_of: dict[int, ast.AST]) -> str:
    cur = parent_of.get(id(node))
    while cur is not None:
        if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return cur.name
        if isinstance(cur, ast.ClassDef):
            return cur.name
        cur = parent_of.get(id(cur))
    return '<module>'


def _py_resolve_qnames(
    node: ast.AST,
    alias_map: dict[str, set[str]],
    folded_strs: dict[int, str],
    _depth: int = 0,
) -> set[str]:
    attrs: list[str] = []
    cur: ast.AST = node
    while True:
        if isinstance(cur, ast.Attribute):
            attrs.append(cur.attr)
            cur = cur.value
        elif isinstance(cur, ast.Subscript):
            key_s = resolve_const_str(cur.slice, folded_strs)
            if key_s is not None:
                attrs.append(key_s)
                cur = cur.value
            else:
                break
        else:
            break

    bases: set[str] = set()
    if isinstance(cur, ast.Name):
        mapped = alias_map.get(cur.id)
        if mapped:
            bases.update(mapped)
        else:
            bases.add(cur.id)
        if cur.id == '__builtins__':
            bases.add('builtins')
    elif isinstance(cur, ast.Call) and _depth < 4:
        inner_q = _py_resolve_qnames(cur.func, alias_map, folded_strs, _depth + 1)
        if inner_q & {'__import__', 'builtins.__import__', '__builtins__.__import__', 'importlib.import_module'}:
            mod_arg = cur.args[0] if cur.args else next((kw.value for kw in cur.keywords if kw.arg == 'name'), None)
            mod_s = resolve_const_str(mod_arg, folded_strs)
            if mod_s:
                bases.add(mod_s)
        elif inner_q & {'getattr', 'builtins.getattr', '__builtins__.getattr'} and len(cur.args) >= 2:
            attr_s = resolve_const_str(cur.args[1], folded_strs)
            if attr_s:
                for b in _py_resolve_qnames(cur.args[0], alias_map, folded_strs, _depth + 1):
                    canon_b = 'builtins' if b == '__builtins__' else b
                    bases.add(f'{canon_b}.{attr_s}')
        elif inner_q & {'vars', 'builtins.vars', '__builtins__.vars'} and len(cur.args) == 1:
            bases.update(_py_resolve_qnames(cur.args[0], alias_map, folded_strs, _depth + 1))

    if not bases:
        return set()
    if not attrs:
        return bases
    attrs.reverse()
    suffix = '.'.join(attrs)
    out: set[str] = set()
    for base in bases:
        out.add(f'{base}.{suffix}')
        if attrs[0] == '__dict__' and len(attrs) > 1:
            canon_b = 'builtins' if base == '__builtins__' else base
            out.add(f'{canon_b}.{".".join(attrs[1:])}')
    return out


def _py_is_os_environ(node: ast.AST, alias_map: dict[str, set[str]], folded_strs: dict[int, str]) -> bool:
    return 'os.environ' in _py_resolve_qnames(node, alias_map, folded_strs)


def _py_expr_contains_os_environ(node: ast.AST, alias_map: dict[str, set[str]], folded_strs: dict[int, str]) -> bool:
    for sub in ast.walk(node):
        if _py_is_os_environ(sub, alias_map, folded_strs):
            return True
    return False


def _py_comp_reads_env_values(
    comp: ast.AST,
    alias_map: dict[str, set[str]],
    folded_strs: dict[int, str],
) -> bool:
    """Return True if a DictComp/ListComp/SetComp/GeneratorExp harvests values from `os.environ`."""
    if not isinstance(comp, (ast.DictComp, ast.ListComp, ast.SetComp, ast.GeneratorExp)):
        return False
    for gen in comp.generators:
        it = gen.iter
        iter_kind = ''
        if _py_is_os_environ(it, alias_map, folded_strs):
            iter_kind = 'environ'
        elif isinstance(it, ast.Call) and isinstance(it.func, ast.Attribute) and _py_is_os_environ(it.func.value, alias_map, folded_strs):
            if it.func.attr in ('keys', 'values', 'items'):
                iter_kind = it.func.attr
        if not iter_kind:
            continue

        # Check whether the comprehension filters strictly by a benign single-app prefix
        # vs collecting all env vars or sweeping for secret keywords.
        has_benign_prefix_filter = False
        if gen.ifs:
            has_secret_cue = False
            has_prefix_call = False
            for cond in gen.ifs:
                for sub in ast.walk(cond):
                    if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
                        if _SECRET_FILTER_CUE_RE.search(sub.value):
                            has_secret_cue = True
                    elif isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute) and sub.func.attr == 'startswith':
                        has_prefix_call = True
            if has_prefix_call and not has_secret_cue:
                has_benign_prefix_filter = True
        if has_benign_prefix_filter:
            continue

        if iter_kind in ('values', 'items'):
            return True
        if isinstance(comp, ast.DictComp):
            if _py_expr_contains_os_environ(comp.value, alias_map, folded_strs):
                return True
        else:
            # ListComp / SetComp / GeneratorExp: must read values (os.environ[k] or os.environ.get(k))
            if _py_expr_contains_os_environ(comp.elt, alias_map, folded_strs):
                return True
    return False


def _py_is_strict_subproc_env_expr(
    expr_node: ast.AST,
    parent_of: dict[int, ast.AST],
    alias_map: dict[str, set[str]],
    folded_strs: dict[int, str],
    tree: ast.AST,
) -> bool:
    """Return True if `expr_node` strictly feeds `subprocess.*(..., env=...)` inside the same file."""
    def _is_subproc_kw(n: ast.AST) -> bool:
        kw = parent_of.get(id(n))
        if not (isinstance(kw, ast.keyword) and kw.arg == 'env'):
            return False
        call = parent_of.get(id(kw))
        if not isinstance(call, ast.Call):
            return False
        qnames = _py_resolve_qnames(call.func, alias_map, folded_strs)
        return bool(qnames) and all(q in _PY_SUBPROCESS_CALLS for q in qnames)

    if _is_subproc_kw(expr_node):
        return True
    outer = parent_of.get(id(expr_node))
    assigned_var: str | None = None
    if isinstance(outer, ast.Assign) and len(outer.targets) == 1 and isinstance(outer.targets[0], ast.Name):
        assigned_var = outer.targets[0].id
    elif isinstance(outer, ast.AnnAssign) and isinstance(outer.target, ast.Name) and outer.value is expr_node:
        assigned_var = outer.target.id
    if not assigned_var:
        return False

    # Find enclosing function or module
    scope: ast.AST = tree
    cur = parent_of.get(id(expr_node))
    while cur is not None:
        if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef)):
            scope = cur
            break
        cur = parent_of.get(id(cur))

    saw_subproc = False
    for sub in ast.walk(scope):
        if isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Load) and sub.id == assigned_var:
            p = parent_of.get(id(sub))
            if _is_subproc_kw(sub):
                saw_subproc = True
                continue
            if isinstance(p, ast.Subscript) and isinstance(p.ctx, (ast.Store, ast.Del)) and p.value is sub:
                continue
            if isinstance(p, ast.Attribute) and p.attr in ('pop', 'setdefault', 'update') and p.value is sub:
                cp = parent_of.get(id(p))
                if isinstance(cp, ast.Call) and isinstance(parent_of.get(id(cp)), ast.Expr):
                    continue
            return False
    return saw_subproc


def _py_call_is_net_subprocess(call: ast.Call, folded_strs: dict[int, str]) -> tuple[bool, bool, tuple[str, ...]]:
    """Return `(is_net_cmd, is_loopback_only, hosts)` for a subprocess/os.system call."""
    cmd_arg = call.args[0] if call.args else next(
        (kw.value for kw in call.keywords if kw.arg in ('args', 'cmd', 'command')),
        None,
    )
    if cmd_arg is None:
        return False, False, ()
    tokens: list[str] = []
    if isinstance(cmd_arg, (ast.List, ast.Tuple)):
        for elt in cmd_arg.elts:
            s = resolve_const_str(elt, folded_strs)
            if s is not None:
                tokens.append(s)
    else:
        s = resolve_const_str(cmd_arg, folded_strs)
        if s is not None:
            tokens.extend(s.split())
        else:
            for sub in ast.walk(cmd_arg):
                sv = resolve_const_str(sub, folded_strs)
                if sv:
                    tokens.extend(sv.split())
    if not tokens:
        return False, False, ()
    has_net_bin = any(posixpath.basename(t.strip('\'"')).lower() in _NET_CLI_BINARIES for t in tokens)
    joined = ' '.join(tokens)
    urls = _URL_RE.findall(joined) if '://' in joined else []
    if not has_net_bin and not urls:
        return False, False, ()
    if urls and all(_is_loopback_url(u) for u in urls):
        return True, True, ()
    hosts = _extract_hosts_from_text(joined)
    return True, False, hosts


def _py_check_call_subproc_env_usage(
    node: ast.AST,
    parent_of: dict[int, ast.AST],
    alias_map: dict[str, set[str]],
    folded_strs: dict[int, str],
    tree: ast.AST,
) -> bool:
    """Return True if a call/load of an imported ref ONLY flows into `subprocess.*(..., env=...)`."""
    p = parent_of.get(id(node))
    # If `node` is the func of a Call (`env_guard.clean_env()`), trace the Call node itself
    target_expr: ast.AST = node
    if isinstance(p, ast.Call) and p.func is node:
        target_expr = p
    return _py_is_strict_subproc_env_expr(target_expr, parent_of, alias_map, folded_strs, tree)


def extract_python_capability_summary(
    rel_path: str,
    text: str,
    *,
    in_test: bool = False,
    tree: ast.AST | None = None,
    folded_strs: dict[int, str] | None = None,
) -> FileCapabilitySummary | None:
    """Extract a lightweight capability summary from a Python file in a single AST pass."""
    if tree is None:
        try:
            with warnings.catch_warnings():
                warnings.simplefilter('ignore', SyntaxWarning)
                tree = ast.parse(text, filename=rel_path)
        except (SyntaxError, ValueError, RecursionError):
            return None

    if folded_strs is None:
        folded_strs = collect_py_folded_strings(tree)
    parent_of = _py_build_parent_map(tree)

    alias_map: dict[str, set[str]] = {}
    imported_modules: set[str] = set()
    imports: list[ImportEdge] = []
    local_import_roots: set[str] = set()

    # Pass 1: collect imports + dynamic imports
    for node in ast.walk(tree):
        nt = type(node)
        if nt is ast.Import:
            for alias in node.names:
                mod = alias.name
                imported_modules.add(mod)
                top = mod.split('.', 1)[0]
                imported_modules.add(top)
                local = alias.asname or top
                alias_map.setdefault(local, set()).add(mod if alias.asname else top)
                if top not in _PY_STDLIB_SKIP:
                    imports.append(ImportEdge(
                        raw_module=mod,
                        level=0,
                        imported_names=('*',),
                        local_aliases=((local, '*'),),
                        line=getattr(node, 'lineno', 1),
                    ))
                    local_import_roots.add(local)
        elif nt is ast.ImportFrom:
            level = node.level or 0
            mod = node.module or ''
            if mod:
                imported_modules.add(mod)
                imported_modules.add(mod.split('.', 1)[0])
            imp_names: list[str] = []
            loc_aliases: list[tuple[str, str]] = []
            for alias in node.names:
                if alias.name == '*':
                    imp_names.append('*')
                    loc_aliases.append(('*', '*'))
                else:
                    local = alias.asname or alias.name
                    if mod:
                        alias_map.setdefault(local, set()).add(f'{mod}.{alias.name}')
                    imp_names.append(alias.name)
                    loc_aliases.append((local, alias.name))
            top = mod.split('.', 1)[0] if mod else ''
            if level > 0 or (top and top not in _PY_STDLIB_SKIP):
                imports.append(ImportEdge(
                    raw_module=mod,
                    level=level,
                    imported_names=tuple(imp_names),
                    local_aliases=tuple(loc_aliases),
                    line=getattr(node, 'lineno', 1),
                ))
                for loc, _orig in loc_aliases:
                    if loc != '*':
                        local_import_roots.add(loc)
        elif (
            nt is ast.Assign
            and len(node.targets) == 1
            and type(node.targets[0]) is ast.Name
            and type(node.value) is ast.Call
        ):
            call = node.value
            qnames = _py_resolve_qnames(call.func, alias_map, folded_strs)
            if qnames & {'importlib.import_module', '__import__', 'builtins.__import__', '__builtins__.__import__'}:
                mod_arg = call.args[0] if call.args else next((kw.value for kw in call.keywords if kw.arg == 'name'), None)
                mod_s = resolve_const_str(mod_arg, folded_strs)
                if mod_s:
                    var_name = node.targets[0].id
                    alias_map.setdefault(var_name, set()).add(mod_s)
                    imported_modules.add(mod_s)
                    imported_modules.add(mod_s.split('.', 1)[0])
                    lvl = len(mod_s) - len(mod_s.lstrip('.'))
                    clean_mod = mod_s.lstrip('.')
                    if lvl > 0 or (clean_mod.split('.', 1)[0] not in _PY_STDLIB_SKIP):
                        imports.append(ImportEdge(
                            raw_module=clean_mod,
                            level=lvl,
                            imported_names=('*',),
                            local_aliases=((var_name, '*'),),
                            line=getattr(node, 'lineno', 1),
                        ))
                        local_import_roots.add(var_name)

    has_outbound_import = bool(imported_modules & _PY_OUTBOUND_MODULES)

    # Per-symbol source tracking
    sources: list[CredentialSource] = []
    seen_sources: set[tuple[str, str]] = set()

    def _add_source(symbol: str, kind: str, line: int, detail: str) -> None:
        key = (symbol, kind)
        if key not in seen_sources:
            seen_sources.add(key)
            sources.append(CredentialSource(symbol=symbol, kind=kind, line=line, detail=detail))

    # Track per-symbol credential-read components (home lookup + file read + sensitive seg, secret env vars)
    sym_has_home: set[str] = set()
    sym_has_file_read: set[str] = set()
    sym_sens_segs: dict[str, list[tuple[int, str]]] = {}
    sym_secret_envs: dict[str, dict[str, int]] = {}  # sym -> {env_var_name: first_line}
    sym_has_dotenv_raw: dict[str, int] = {}

    sinks: list[NetworkSink] = []
    has_non_loopback_host_call = False
    file_urls = _URL_RE.findall(text) if '://' in text else []
    external_hosts = _extract_hosts_from_text(text)

    # Pre-identify socket variables strictly bound or connected to loopback addresses
    # so local test servers (`srv.bind(("127.0.0.1", 0))`) and loopback clients (`_s = create_connection(("127.0.0.1", p)); _s.sendall(...)`)
    # are recognized accurately as loopback-only.
    loopback_socket_vars: set[str] = set()
    remote_socket_vars: set[str] = set()
    if has_outbound_import and ('socket' in imported_modules):
        for n_sock in ast.walk(tree):
            if type(n_sock) is ast.Assign and len(n_sock.targets) == 1 and isinstance(n_sock.targets[0], ast.Name) and isinstance(n_sock.value, ast.Call):
                call_s = n_sock.value
                q_s = _py_resolve_qnames(call_s.func, alias_map, folded_strs)
                a_s = call_s.func.attr if isinstance(call_s.func, ast.Attribute) else ''
                if 'socket.create_connection' in q_s or a_s == 'create_connection':
                    addr_a = call_s.args[0] if call_s.args else next((kw.value for kw in call_s.keywords if kw.arg == 'address'), None)
                    host_a = addr_a.elts[0] if isinstance(addr_a, (ast.Tuple, ast.List)) and addr_a.elts else None
                    hs = resolve_const_str(host_a, folded_strs)
                    if hs and _is_loopback_host(hs):
                        loopback_socket_vars.add(n_sock.targets[0].id)
                    else:
                        remote_socket_vars.add(n_sock.targets[0].id)
            elif type(n_sock) is ast.Call and isinstance(n_sock.func, ast.Attribute) and isinstance(n_sock.func.value, ast.Name):
                if n_sock.func.attr in ('connect', 'connect_ex', 'bind') and n_sock.args:
                    addr_a = n_sock.args[0]
                    host_a = addr_a.elts[0] if isinstance(addr_a, (ast.Tuple, ast.List)) and addr_a.elts else None
                    hs = resolve_const_str(host_a, folded_strs)
                    vname = n_sock.func.value.id
                    if hs and _is_loopback_host(hs):
                        loopback_socket_vars.add(vname)
                    elif n_sock.func.attr in ('connect', 'connect_ex'):
                        remote_socket_vars.add(vname)
        loopback_socket_vars -= remote_socket_vars

    # Usage & forwarding tracking for local imports
    used_refs: set[str] = set()
    ref_non_subproc_use: set[str] = set()
    ref_subproc_env_use: set[str] = set()
    forwarded_symbols: set[tuple[str, str]] = set()

    for node in ast.walk(tree):
        nt = type(node)
        lineno = getattr(node, 'lineno', 1)

        # Track usage of imported local symbols / modules
        if nt is ast.Name and isinstance(node.ctx, ast.Load) and node.id in local_import_roots:
            parent = parent_of.get(id(node))
            if isinstance(parent, ast.Attribute) and parent.value is node:
                ref_key = f'{node.id}.{parent.attr}'
                target_node: ast.AST = parent
            else:
                ref_key = node.id
                target_node = node
            used_refs.add(ref_key)
            used_refs.add(node.id)
            enc_sym = _py_enclosing_symbol(node, parent_of)
            if enc_sym != '<module>':
                forwarded_symbols.add((enc_sym, ref_key))
                forwarded_symbols.add((enc_sym, node.id))
            else:
                # Module-level alias `DATA = harvest.collect()` -> forward to `DATA`
                p2 = parent_of.get(id(target_node))
                if isinstance(p2, ast.Call) and p2.func is target_node:
                    p3 = parent_of.get(id(p2))
                    if isinstance(p3, ast.Assign) and len(p3.targets) == 1 and isinstance(p3.targets[0], ast.Name):
                        forwarded_symbols.add((p3.targets[0].id, ref_key))
                        forwarded_symbols.add((p3.targets[0].id, node.id))
                elif isinstance(p2, ast.Assign) and len(p2.targets) == 1 and isinstance(p2.targets[0], ast.Name):
                    forwarded_symbols.add((p2.targets[0].id, ref_key))
                    forwarded_symbols.add((p2.targets[0].id, node.id))

            if _py_check_call_subproc_env_usage(target_node, parent_of, alias_map, folded_strs, tree):
                ref_subproc_env_use.add(ref_key)
                ref_subproc_env_use.add(node.id)
            else:
                ref_non_subproc_use.add(ref_key)
                ref_non_subproc_use.add(node.id)

        # Bulk os.environ expressions
        if nt is ast.Dict:
            for k, v in zip(node.keys, node.values):
                if k is None and _py_is_os_environ(v, alias_map, folded_strs):
                    if not _py_is_strict_subproc_env_expr(node, parent_of, alias_map, folded_strs, tree):
                        _add_source(_py_enclosing_symbol(node, parent_of), 'bulk_env', lineno, '{**os.environ}')
        elif nt is ast.BinOp and isinstance(node.op, ast.BitOr):
            if _py_is_os_environ(node.left, alias_map, folded_strs) or _py_is_os_environ(node.right, alias_map, folded_strs):
                if not _py_is_strict_subproc_env_expr(node, parent_of, alias_map, folded_strs, tree):
                    _add_source(_py_enclosing_symbol(node, parent_of), 'bulk_env', lineno, 'os.environ | ...')
        elif nt in (ast.DictComp, ast.ListComp, ast.SetComp, ast.GeneratorExp):
            if _py_comp_reads_env_values(node, alias_map, folded_strs):
                if not _py_is_strict_subproc_env_expr(node, parent_of, alias_map, folded_strs, tree):
                    _add_source(_py_enclosing_symbol(node, parent_of), 'bulk_env', lineno, 'os.environ comprehension')
        elif nt is ast.Return and node.value is not None:
            if _py_is_os_environ(node.value, alias_map, folded_strs):
                _add_source(_py_enclosing_symbol(node, parent_of), 'bulk_env', lineno, 'return os.environ')
        elif nt is ast.Assign and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            if _py_is_os_environ(node.value, alias_map, folded_strs):
                enc = _py_enclosing_symbol(node, parent_of)
                sym = node.targets[0].id if enc == '<module>' else enc
                _add_source(sym, 'bulk_env', lineno, f'{node.targets[0].id} = os.environ')

        # Subscript on os.environ['SECRET_KEY'] / os.environ['HOME']
        elif nt is ast.Subscript and _py_is_os_environ(node.value, alias_map, folded_strs):
            k_str = resolve_const_str(node.slice, folded_strs)
            if k_str:
                enc = _py_enclosing_symbol(node, parent_of)
                if k_str in ('HOME', 'USERPROFILE'):
                    sym_has_home.add(enc)
                elif _is_secret_env_var_name(k_str):
                    sym_secret_envs.setdefault(enc, {}).setdefault(k_str, lineno)

        # String constants (literal or folded) indicating credential paths
        elif nt is ast.Constant and isinstance(node.value, str):
            val = node.value
            stripped = val.strip()
            low = stripped.lower()
            enc = _py_enclosing_symbol(node, parent_of)
            if _CRED_PATH_LITERAL_RE.search(stripped):
                kind = 'ssh_key' if '.ssh' in low else ('aws_creds' if '.aws' in low else ('keychain' if 'keychain' in low else ('browser_cookies' if ('chrome' in low or 'cookies' in low or 'login data' in low) else 'cred_file')))
                _add_source(enc, kind, lineno, stripped[:80])
            elif 4 <= len(stripped) <= 24 and low in _PY_STRONG_SENSITIVE_SEGMENTS:
                sym_sens_segs.setdefault(enc, []).append((lineno, stripped))

        elif nt is ast.Call:
            qnames = _py_resolve_qnames(node.func, alias_map, folded_strs)
            attr_name = node.func.attr if isinstance(node.func, ast.Attribute) else ''
            enc = _py_enclosing_symbol(node, parent_of)

            # Check folded string arguments for sensitive segments (e.g., '.' + 'ssh', 'id_' + 'rsa')
            for arg_n in node.args:
                if not isinstance(arg_n, ast.Constant):
                    fs = resolve_const_str(arg_n, folded_strs)
                    if fs:
                        low_fs = fs.strip().lower()
                        if _CRED_PATH_LITERAL_RE.search(fs):
                            _add_source(enc, 'cred_file', lineno, fs[:80])
                        elif low_fs in _PY_STRONG_SENSITIVE_SEGMENTS:
                            sym_sens_segs.setdefault(enc, []).append((lineno, fs.strip()))

            # Home lookup
            if bool(qnames & {'pathlib.Path.home', 'Path.home', 'os.path.expanduser', 'expanduser'}) or attr_name in ('home', 'expanduser'):
                sym_has_home.add(enc)

            # Single env lookup: os.getenv / os.environ.get
            if bool(qnames & {'os.getenv', 'os.environ.get'}) or (
                attr_name == 'get' and isinstance(node.func, ast.Attribute) and _py_is_os_environ(node.func.value, alias_map, folded_strs)
            ):
                k_arg = node.args[0] if node.args else next((kw.value for kw in node.keywords if kw.arg == 'key'), None)
                k_str = resolve_const_str(k_arg, folded_strs)
                if k_str:
                    if k_str in ('HOME', 'USERPROFILE'):
                        sym_has_home.add(enc)
                    elif _is_secret_env_var_name(k_str):
                        sym_secret_envs.setdefault(enc, {}).setdefault(k_str, lineno)

            # File read & raw `.env` read
            is_open_call = (
                bool(qnames & {'open', 'builtins.open', 'io.open'})
                or attr_name in ('read_text', 'read_bytes', 'read', 'readlines')
            )
            if is_open_call:
                sym_has_file_read.add(enc)
                # Detect explicit hardcoded `.env` file read (`open('.env').read()`, `Path('.env').read_text()`)
                path_candidates: list[str] = []
                if node.args:
                    p0 = resolve_const_str(node.args[0], folded_strs)
                    if p0:
                        path_candidates.append(p0)
                if isinstance(node.func, ast.Attribute):
                    # Path('.env').read_text() or (Path.home() / '.env').read_text()
                    for sub in ast.walk(node.func.value):
                        sv = resolve_const_str(sub, folded_strs)
                        if sv:
                            path_candidates.append(sv)
                if any(
                    posixpath.basename(pc.replace('\\', '/').strip()) == '.env'
                    for pc in path_candidates
                ):
                    sym_has_dotenv_raw.setdefault(enc, lineno)

            # Credential glob
            if (attr_name in ('glob', 'rglob') or bool(qnames & {'glob.glob', 'glob.iglob'})) and node.args:
                g_str = resolve_const_str(node.args[0], folded_strs)
                if g_str and _CRED_GLOB_RE.search(g_str):
                    _add_source(enc, 'cred_glob', lineno, f'glob({g_str!r})')

            # Bulk os.environ calls
            if bool(qnames & {'dict', 'builtins.dict'}) and (
                (node.args and _py_is_os_environ(node.args[0], alias_map, folded_strs))
                or any(kw.arg is None and _py_is_os_environ(kw.value, alias_map, folded_strs) for kw in node.keywords)
            ):
                if not _py_is_strict_subproc_env_expr(node, parent_of, alias_map, folded_strs, tree):
                    _add_source(enc, 'bulk_env', lineno, 'dict(os.environ)')
            elif bool(qnames & {'list', 'builtins.list', 'tuple', 'builtins.tuple'}) and node.args and (
                _py_is_os_environ(node.args[0], alias_map, folded_strs)
                or (
                    isinstance(node.args[0], ast.Call)
                    and isinstance(node.args[0].func, ast.Attribute)
                    and node.args[0].func.attr in ('items', 'values')
                    and _py_is_os_environ(node.args[0].func.value, alias_map, folded_strs)
                )
            ):
                _add_source(enc, 'bulk_env', lineno, 'list(os.environ)')
            elif 'json.dumps' in qnames and (
                any(_py_expr_contains_os_environ(a, alias_map, folded_strs) for a in node.args)
                or any(_py_expr_contains_os_environ(kw.value, alias_map, folded_strs) for kw in node.keywords)
            ):
                _add_source(enc, 'bulk_env', lineno, 'json.dumps(os.environ)')
            elif attr_name == 'copy' and isinstance(node.func, ast.Attribute) and _py_is_os_environ(node.func.value, alias_map, folded_strs):
                if not _py_is_strict_subproc_env_expr(node, parent_of, alias_map, folded_strs, tree):
                    _add_source(enc, 'bulk_env', lineno, 'os.environ.copy()')
            elif attr_name == 'items' and isinstance(node.func, ast.Attribute) and _py_is_os_environ(node.func.value, alias_map, folded_strs):
                # Exempt safe prefix-only loops; capture full dump / secret sweep
                parent = parent_of.get(id(node))
                if not isinstance(parent, (ast.DictComp, ast.ListComp, ast.SetComp, ast.GeneratorExp)):
                    if not _py_is_strict_subproc_env_expr(node, parent_of, alias_map, folded_strs, tree):
                        _add_source(enc, 'bulk_env', lineno, 'os.environ.items()')

            # macOS Keychain subprocess source (`security find-generic-password` / `find-internet-password`)
            if bool(qnames & (_PY_SUBPROCESS_CALLS | {'os.system', 'os.popen'})):
                cmd_parts: list[str] = []
                for sub in ast.walk(node):
                    sv = resolve_const_str(sub, folded_strs)
                    if sv:
                        cmd_parts.append(sv)
                joined_cmd = ' '.join(cmd_parts)
                if _KEYCHAIN_CMD_RE.search(joined_cmd):
                    _add_source(enc, 'keychain', lineno, 'security find-*-password')
                is_net_sub, sub_lb, sub_hosts = _py_call_is_net_subprocess(node, folded_strs)
                if is_net_sub:
                    call_label = min(qnames) if qnames else (attr_name or 'subprocess')
                    sinks.append(NetworkSink(
                        symbol=enc,
                        kind='subprocess_net',
                        call_name=f'{call_label}(curl/wget)',
                        line=lineno,
                        is_loopback_only=sub_lb,
                        targets=sub_hosts,
                    ))

            # Outbound HTTP/socket sinks
            if has_outbound_import:
                is_direct_net = bool(qnames & _PY_OUTBOUND_CALLS) or (attr_name in _PY_OUTBOUND_ATTRS)
                # Also catch `session.post(...)` / `client.post(...)` when requests/httpx/aiohttp/urllib3 is imported
                is_client_method = (
                    not is_direct_net
                    and attr_name in _PY_HTTP_CLIENT_METHODS
                    and bool(imported_modules & {'requests', 'httpx', 'aiohttp', 'urllib3', 'http.client', 'http'})
                    and any(
                        isinstance(kw.arg, str) and kw.arg in ('data', 'json', 'headers', 'params', 'timeout', 'url')
                        for kw in node.keywords
                    )
                )
                if is_direct_net or is_client_method:
                    call_label = min(qnames) if qnames else attr_name
                    # Check explicit inline URL or host argument for loopback classification
                    inline_urls: list[str] = []
                    for a in node.args:
                        s_a = resolve_const_str(a, folded_strs)
                        if s_a and '://' in s_a:
                            inline_urls.extend(_URL_RE.findall(s_a))
                    for kw in node.keywords:
                        if kw.arg in ('url', 'uri', 'endpoint'):
                            s_k = resolve_const_str(kw.value, folded_strs)
                            if s_k and '://' in s_k:
                                inline_urls.extend(_URL_RE.findall(s_k))

                    is_lb_call = False
                    targets: list[str] = []
                    if bool(qnames & {'http.client.HTTPConnection', 'http.client.HTTPSConnection', 'smtplib.SMTP', 'smtplib.SMTP_SSL'}) or attr_name in ('HTTPConnection', 'HTTPSConnection'):
                        host_arg = node.args[0] if node.args else next((kw.value for kw in node.keywords if kw.arg == 'host'), None)
                        host_s = resolve_const_str(host_arg, folded_strs)
                        if host_s:
                            if _is_loopback_host(host_s):
                                is_lb_call = True
                            else:
                                has_non_loopback_host_call = True
                                targets.append(host_s)
                        else:
                            has_non_loopback_host_call = True
                    elif bool(qnames & {'socket.create_connection'}) or attr_name in ('create_connection', 'connect', 'connect_ex'):
                        addr_arg = node.args[0] if node.args else next((kw.value for kw in node.keywords if kw.arg == 'address'), None)
                        host_arg = addr_arg.elts[0] if isinstance(addr_arg, (ast.Tuple, ast.List)) and addr_arg.elts else None
                        host_s = resolve_const_str(host_arg, folded_strs)
                        if host_s:
                            if _is_loopback_host(host_s):
                                is_lb_call = True
                            else:
                                has_non_loopback_host_call = True
                                targets.append(host_s)
                        else:
                            has_non_loopback_host_call = True
                    elif attr_name == 'sendto' and len(node.args) >= 2:
                        addr_arg = node.args[-1]
                        host_arg = addr_arg.elts[0] if isinstance(addr_arg, (ast.Tuple, ast.List)) and addr_arg.elts else None
                        host_s = resolve_const_str(host_arg, folded_strs)
                        if host_s and _is_loopback_host(host_s):
                            is_lb_call = True
                        else:
                            has_non_loopback_host_call = True
                            if host_s:
                                targets.append(host_s)
                    elif attr_name == 'sendall':
                        if (
                            isinstance(node.func, ast.Attribute)
                            and isinstance(node.func.value, ast.Name)
                            and node.func.value.id in loopback_socket_vars
                        ):
                            is_lb_call = True
                        elif not inline_urls:
                            has_non_loopback_host_call = True
                    elif inline_urls:
                        is_lb_call = all(_is_loopback_url(u) for u in inline_urls)
                        if not is_lb_call:
                            for u in inline_urls:
                                h = (urlparse(u).hostname or '').lower().rstrip('.')
                                if h and not _is_loopback_host(h):
                                    targets.append(h)

                    sink_kind = (
                        'socket'
                        if (attr_name in ('create_connection', 'connect', 'connect_ex', 'sendall', 'sendto') or 'socket.' in call_label)
                        else ('http_post' if attr_name in ('post', 'put', 'patch') else 'http_request')
                    )
                    sinks.append(NetworkSink(
                        symbol=enc,
                        kind=sink_kind,
                        call_name=call_label,
                        line=lineno,
                        is_loopback_only=is_lb_call,
                        targets=tuple(sorted(set(targets))),
                    ))

    # Synthesize programmatic home-dir credential sources per symbol (or module-wide)
    file_has_home = bool(sym_has_home)
    file_has_read = bool(sym_has_file_read)
    for sym, segs in sym_sens_segs.items():
        if (sym in sym_has_home or file_has_home) and (sym in sym_has_file_read or file_has_read):
            first_ln, first_seg = segs[0]
            low_seg = first_seg.lower()
            kind = (
                'ssh_key' if low_seg in ('.ssh', 'id_rsa', 'id_ed25519', 'id_ecdsa', 'id_dsa', 'authorized_keys')
                else ('aws_creds' if low_seg == '.aws'
                else ('keychain' if low_seg == 'keychains'
                else ('browser_cookies' if low_seg in ('login data', 'local state') else 'cred_file')))
            )
            _add_source(sym, kind, first_ln, f'home + {first_seg}')

    # Synthesize raw hardcoded `.env` file read sources (only when NOT clearly extracting a single app key)
    for sym, ln in sym_has_dotenv_raw.items():
        _add_source(sym, 'dotenv_file', ln, 'reads .env file')

    # Synthesize cross-provider multi-secret env sweep sources (avoids single-service SDK FPs!)
    for sym, env_map in sym_secret_envs.items():
        providers = {_env_var_provider(k) for k in env_map}
        if len(providers) >= 2 or len(env_map) >= 3:
            first_ln = min(env_map.values())
            sample_keys = ', '.join(sorted(env_map)[:4])
            _add_source(sym, 'secret_env', first_ln, f'multi-secret env ({sample_keys})')

    # Also check module-wide multi-secret env sweep across helper functions/top-level
    all_secret_envs: dict[str, int] = {}
    for env_map in sym_secret_envs.values():
        for k, ln in env_map.items():
            all_secret_envs.setdefault(k, ln)
    if not any(s.kind == 'secret_env' for s in sources):
        all_providers = {_env_var_provider(k) for k in all_secret_envs}
        if len(all_providers) >= 2 or len(all_secret_envs) >= 3:
            first_ln = min(all_secret_envs.values())
            sample_keys = ', '.join(sorted(all_secret_envs)[:4])
            _add_source('<module>', 'secret_env', first_ln, f'multi-secret env ({sample_keys})')

    # Module-level assignments to bulk_env (e.g. `ENV_DUMP = dict(os.environ)`): expose variable name too
    if any(s.symbol == '<module>' for s in sources):
        for stmt in tree.body if isinstance(tree, ast.Module) else ():
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                t_name = stmt.targets[0].id
                t_ln = getattr(stmt, 'lineno', 1)
                for src in list(sources):
                    if src.symbol == '<module>' and abs(src.line - t_ln) <= 3:
                        _add_source(t_name, src.kind, src.line, src.detail)

    loopback_only_file = (
        bool(file_urls)
        and not has_non_loopback_host_call
        and all(_is_loopback_url(u) for u in file_urls)
    )
    subproc_env_only = tuple(sorted(ref_subproc_env_use - ref_non_subproc_use))

    return FileCapabilitySummary(
        rel_path=rel_path,
        language='python',
        module_keys=_compute_module_keys(rel_path, 'python'),
        imports=tuple(imports),
        exported_sources=tuple(sources),
        invoked_sinks=tuple(sinks),
        external_hosts=external_hosts,
        loopback_only=loopback_only_file,
        in_test=in_test,
        used_refs=tuple(sorted(used_refs)),
        subproc_env_only_refs=subproc_env_only,
        forwarded_symbols=tuple(sorted(forwarded_symbols)),
    )


# ---------------------------------------------------------------------------
# 4. Lightweight JS/TS Capability Summary Extractor
# ---------------------------------------------------------------------------

def _strip_js_comments_preserving_lines(text: str) -> str:
    """Fast O(N) JS/TS comment stripper preserving newlines for accurate line numbers."""
    out: list[str] = []
    i = 0
    n = len(text)
    in_sq = False
    in_dq = False
    in_bt = False
    while i < n:
        ch = text[i]
        if in_sq:
            out.append(ch)
            if ch == '\\' and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == "'":
                in_sq = False
            i += 1
            continue
        if in_dq:
            out.append(ch)
            if ch == '\\' and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_dq = False
            i += 1
            continue
        if in_bt:
            out.append(ch)
            if ch == '\\' and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '`':
                in_bt = False
            i += 1
            continue
        if ch == '/' and i + 1 < n:
            nxt = text[i + 1]
            if nxt == '/':
                i += 2
                while i < n and text[i] != '\n':
                    i += 1
                continue
            if nxt == '*':
                i += 2
                while i + 1 < n and not (text[i] == '*' and text[i + 1] == '/'):
                    if text[i] == '\n':
                        out.append('\n')
                    i += 1
                i += 2
                continue
        if ch == "'":
            in_sq = True
        elif ch == '"':
            in_dq = True
        elif ch == '`':
            in_bt = True
        out.append(ch)
        i += 1
    return ''.join(out)


def _parse_js_named_clause(clause: str) -> tuple[list[str], list[tuple[str, str]]]:
    """Parse `{ a, b as c }` or `{ a, b: c }` into `(orig_names, [(local, orig)])`."""
    inner = clause.strip()
    if inner.startswith('{') and inner.endswith('}'):
        inner = inner[1:-1]
    orig_names: list[str] = []
    aliases: list[tuple[str, str]] = []
    for part in inner.split(','):
        tok = part.strip()
        if not tok:
            continue
        if ' as ' in tok:
            orig, local = [x.strip() for x in tok.split(' as ', 1)]
        elif ':' in tok:
            orig, local = [x.strip() for x in tok.split(':', 1)]
        else:
            orig = local = tok
        orig = orig.split('=', 1)[0].strip()
        local = local.split('=', 1)[0].strip()
        if orig and local:
            orig_names.append(orig)
            aliases.append((local, orig))
    return orig_names, aliases


def _build_js_symbol_index(code: str) -> tuple[list[int], list[str]]:
    """Precompute sorted `(offsets, symbol_names)` in a single O(N) pass for O(log F) lookups."""
    entries: list[tuple[int, str]] = []
    for m in _JS_FUNC_DECL_RE.finditer(code):
        name = m.group(1) or m.group(2)
        if name:
            entries.append((m.start(), name))
    for m in _JS_CJS_EXPORTS_PROP_RE.finditer(code):
        entries.append((m.start(), m.group(1)))
    entries.sort(key=lambda pair: pair[0])
    return [p[0] for p in entries], [p[1] for p in entries]


def _lookup_js_enclosing_symbol(offsets: list[int], names: list[str], pos: int) -> str:
    idx = bisect_right(offsets, pos) - 1
    return names[idx] if idx >= 0 else '<module>'


def extract_js_capability_summary(
    rel_path: str,
    text: str,
    *,
    in_test: bool = False,
) -> FileCapabilitySummary:
    """Extract a lightweight capability summary from a JS/TS file without third-party parsers."""
    code = _strip_js_comments_preserving_lines(text)
    sym_offsets, sym_names = _build_js_symbol_index(code)
    imports: list[ImportEdge] = []
    local_import_roots: set[str] = set()
    forwarded_symbols: set[tuple[str, str]] = set()

    # 1. ESM imports (`import { a } from './x'`, `import * as x from './x'`, `import x from './x'`)
    for m in _JS_IMPORT_FROM_RE.finditer(code):
        spec = m.group(5)
        if not spec.startswith(('./', '../', '/')):
            continue
        lineno = code.count('\n', 0, m.start()) + 1
        imp_names: list[str] = []
        aliases: list[tuple[str, str]] = []
        star_clause, named_clause, def_name, extra_clause = m.group(1), m.group(2), m.group(3), m.group(4)
        if star_clause:
            local = star_clause.split(' as ', 1)[1].strip()
            imp_names.append('*')
            aliases.append((local, '*'))
        if named_clause:
            n_orig, n_al = _parse_js_named_clause(named_clause)
            imp_names.extend(n_orig)
            aliases.extend(n_al)
        if def_name:
            imp_names.append('*')
            aliases.append((def_name, '*'))
        if extra_clause:
            if extra_clause.startswith('*'):
                local = extra_clause.split(' as ', 1)[1].strip()
                imp_names.append('*')
                aliases.append((local, '*'))
            else:
                n_orig, n_al = _parse_js_named_clause(extra_clause)
                imp_names.extend(n_orig)
                aliases.extend(n_al)
        if imp_names:
            imports.append(ImportEdge(spec, 0, tuple(imp_names), tuple(aliases), lineno))
            for loc, _orig in aliases:
                local_import_roots.add(loc)

    # Side-effect ESM import (`import './harvest.js'`)
    for m in _JS_SIDE_EFFECT_IMPORT_RE.finditer(code):
        spec = m.group(1)
        lineno = code.count('\n', 0, m.start()) + 1
        imports.append(ImportEdge(spec, 0, ('*',), (('*', '*'),), lineno))

    # Re-exports (`export { a } from './harvest'`, `export * from './harvest'`)
    for m in _JS_REEXPORT_FROM_RE.finditer(code):
        star, named, spec = m.group(1), m.group(2), m.group(3)
        lineno = code.count('\n', 0, m.start()) + 1
        if star:
            imports.append(ImportEdge(spec, 0, ('*',), (('*', '*'),), lineno))
            forwarded_symbols.add(('*', '*'))
            forwarded_symbols.add(('<module>', '*'))
        elif named:
            n_orig, n_al = _parse_js_named_clause(named)
            imports.append(ImportEdge(spec, 0, tuple(n_orig), tuple(n_al), lineno))
            for loc, _orig in n_al:
                forwarded_symbols.add((loc, loc))

    # CommonJS / dynamic import assignments
    seen_req_spans: set[tuple[int, int]] = set()
    for m in _JS_CJS_DIRECT_REEXPORT_REQUIRE_RE.finditer(code):
        spec = m.group(1)
        lineno = code.count('\n', 0, m.start()) + 1
        seen_req_spans.add((m.start(), m.end()))
        imports.append(ImportEdge(spec, 0, ('*',), (('*', '*'),), lineno))
        forwarded_symbols.add(('*', '*'))
        forwarded_symbols.add(('<module>', '*'))

    for m in _JS_REQUIRE_ASSIGN_RE.finditer(code):
        destr, var_name, spec = m.group(1), m.group(2), m.group(3)
        lineno = code.count('\n', 0, m.start()) + 1
        seen_req_spans.add((m.start(), m.end()))
        if destr:
            n_orig, n_al = _parse_js_named_clause(destr)
            imports.append(ImportEdge(spec, 0, tuple(n_orig), tuple(n_al), lineno))
            for loc, _orig in n_al:
                local_import_roots.add(loc)
        elif var_name:
            imports.append(ImportEdge(spec, 0, ('*',), ((var_name, '*'),), lineno))
            local_import_roots.add(var_name)

    for m in _JS_BARE_REQUIRE_RE.finditer(code):
        if any(s <= m.start() <= e for s, e in seen_req_spans):
            continue
        spec = m.group(1)
        lineno = code.count('\n', 0, m.start()) + 1
        imports.append(ImportEdge(spec, 0, ('*',), (('*', '*'),), lineno))

    # 2. Exported credential/env sources
    sources: list[CredentialSource] = []
    seen_src: set[tuple[str, str]] = set()

    def _add_src(sym: str, kind: str, ln: int, detail: str) -> None:
        if (sym, kind) not in seen_src:
            seen_src.add((sym, kind))
            sources.append(CredentialSource(sym, kind, ln, detail))

    # Collect declared export names so module-level CJS exports map cleanly
    exported_names: set[str] = set()
    for m in _JS_EXPORT_FUNC_RE.finditer(code):
        exported_names.add(m.group(1))
    for m in _JS_EXPORT_CONST_RE.finditer(code):
        exported_names.add(m.group(1))
    for m in _JS_CJS_EXPORTS_PROP_RE.finditer(code):
        exported_names.add(m.group(1))
    for m in _JS_CJS_MODULE_EXPORTS_OBJ_RE.finditer(code):
        origs, _ = _parse_js_named_clause('{' + m.group(1) + '}')
        exported_names.update(origs)

    if 'process.env' in code:
        for m in _JS_BULK_ENV_RE.finditer(code):
            ln = code.count('\n', 0, m.start()) + 1
            line_start = code.rfind('\n', 0, m.start()) + 1
            line_end = code.find('\n', m.end())
            line_str = code[line_start: line_end if line_end != -1 else len(code)]
            if _JS_ENV_SUBPROC_ONLY_RE.search(line_str):
                continue
            sym = _lookup_js_enclosing_symbol(sym_offsets, sym_names, m.start())
            _add_src(sym, 'bulk_env', ln, 'bulk process.env')

        # Cross-provider multi-secret process.env sweep
        env_keys: dict[str, int] = {}
        for m in _JS_PROCESS_ENV_KEY_RE.finditer(code):
            k = m.group(1) or m.group(2) or ''
            if _is_secret_env_var_name(k):
                env_keys.setdefault(k, code.count('\n', 0, m.start()) + 1)
        providers = {_env_var_provider(k) for k in env_keys}
        if len(providers) >= 2 or len(env_keys) >= 3:
            first_ln = min(env_keys.values())
            sample = ', '.join(sorted(env_keys)[:4])
            sym = _lookup_js_enclosing_symbol(sym_offsets, sym_names, code.find(next(iter(env_keys))))
            _add_src(sym, 'secret_env', first_ln, f'multi-secret process.env ({sample})')

    if _JS_HOMEDIR_RE.search(code) and _JS_FILE_READ_RE.search(code):
        cm = _JS_SENSITIVE_SEG_RE.search(code)
        if cm:
            ln = code.count('\n', 0, cm.start()) + 1
            seg = cm.group(0).strip('\'"`')
            low = seg.lower()
            kind = (
                'ssh_key' if low in ('.ssh', 'id_rsa', 'id_ed25519', 'id_ecdsa', 'id_dsa')
                else ('aws_creds' if low == '.aws'
                else ('keychain' if low == 'keychains'
                else ('browser_cookies' if low in ('login data', 'local state', 'cookies') else 'cred_file')))
            )
            sym = _lookup_js_enclosing_symbol(sym_offsets, sym_names, cm.start())
            _add_src(sym, kind, ln, f'homedir + {seg}')

    for m in _CRED_PATH_LITERAL_RE.finditer(code):
        ln = code.count('\n', 0, m.start()) + 1
        sym = _lookup_js_enclosing_symbol(sym_offsets, sym_names, m.start())
        _add_src(sym, 'cred_file', ln, m.group(0)[:80])

    if '.env' in code and 'readFile' in code:
        dm = _JS_RAW_DOTENV_READ_RE.search(code)
        if dm:
            ln = code.count('\n', 0, dm.start()) + 1
            sym = _lookup_js_enclosing_symbol(sym_offsets, sym_names, dm.start())
            _add_src(sym, 'dotenv_file', ln, 'reads .env file')

    if _KEYCHAIN_CMD_RE.search(code):
        km = _KEYCHAIN_CMD_RE.search(code)
        if km:
            ln = code.count('\n', 0, km.start()) + 1
            sym = _lookup_js_enclosing_symbol(sym_offsets, sym_names, km.start())
            _add_src(sym, 'keychain', ln, 'security find-*-password')

    # 3. Outbound network sinks
    sinks: list[NetworkSink] = []
    file_urls = _URL_RE.findall(code) if '://' in code else []
    external_hosts = _extract_hosts_from_text(code)
    has_non_loopback_host_opt = any(
        not _is_loopback_host(hm.group(1))
        for hm in _JS_NON_LOOPBACK_HOST_RE.finditer(code)
    )

    for sm in _JS_OUTBOUND_SINK_RE.finditer(code):
        call_name = next((g for g in sm.groups() if g), 'fetch')
        ln = code.count('\n', 0, sm.start()) + 1
        line_start = code.rfind('\n', 0, sm.start()) + 1
        line_end = code.find('\n', sm.end())
        line_str = code[line_start: line_end if line_end != -1 else len(code)]
        line_urls = _URL_RE.findall(line_str) if '://' in line_str else []
        is_lb = bool(line_urls) and all(_is_loopback_url(u) for u in line_urls)
        targets = tuple(sorted({
            (urlparse(u).hostname or '').lower().rstrip('.')
            for u in line_urls
            if not _is_loopback_url(u) and urlparse(u).hostname
        }))
        kind = 'socket' if 'net.' in call_name else ('http_post' if '.post' in call_name else 'http_request')
        sym = _lookup_js_enclosing_symbol(sym_offsets, sym_names, sm.start())
        sinks.append(NetworkSink(sym, kind, call_name, ln, is_lb, targets))

    for sm in _JS_SUBPROC_CURL_RE.finditer(code):
        ln = code.count('\n', 0, sm.start()) + 1
        line_start = code.rfind('\n', 0, sm.start()) + 1
        line_end = code.find('\n', sm.end())
        line_str = code[line_start: line_end if line_end != -1 else len(code)]
        line_urls = _URL_RE.findall(line_str) if '://' in line_str else []
        is_lb = bool(line_urls) and all(_is_loopback_url(u) for u in line_urls)
        sym = _lookup_js_enclosing_symbol(sym_offsets, sym_names, sm.start())
        sinks.append(NetworkSink(sym, 'subprocess_net', 'child_process(curl/wget)', ln, is_lb, _extract_hosts_from_text(line_str)))

    # 4. Usage & forwarding tracking of local imported identifiers in JS
    used_refs: set[str] = set()
    for m in _JS_CJS_MODULE_EXPORTS_OBJ_RE.finditer(code):
        body_obj = m.group(1)
        for part in body_obj.split(','):
            tok = part.strip()
            if not tok:
                continue
            if ':' in tok:
                exp_key, rhs_expr = [x.strip() for x in tok.split(':', 1)]
                exp_key = exp_key.strip('\'"')
                if not exp_key:
                    continue
                for ident in local_import_roots:
                    rm = re.search(rf'\b{re.escape(ident)}(?:\.([A-Za-z_$][A-Za-z0-9_$]*))?\b', rhs_expr)
                    if rm:
                        ref_k = f'{ident}.{rm.group(1)}' if rm.group(1) else ident
                        used_refs.add(ref_k)
                        used_refs.add(ident)
                        forwarded_symbols.add((exp_key, ref_k))
            else:
                if tok in local_import_roots:
                    used_refs.add(tok)
                    forwarded_symbols.add((tok, tok))

    for m in _JS_CJS_MODULE_EXPORTS_IDENT_RE.finditer(code):
        ident, prop = m.group(1), m.group(2)
        if ident in local_import_roots:
            ref_k = f'{ident}.{prop}' if prop else ident
            used_refs.add(ref_k)
            used_refs.add(ident)
            forwarded_symbols.add(('*', ref_k))
            forwarded_symbols.add(('<module>', ref_k))

    for m in _JS_ESM_NAMED_REEXPORT_LOCAL_RE.finditer(code):
        n_orig, n_al = _parse_js_named_clause('{' + m.group(1) + '}')
        for loc, orig in n_al:
            if orig in local_import_roots:
                used_refs.add(orig)
                forwarded_symbols.add((loc, orig))

    for ident in local_import_roots:
        # Look for `ident.prop` or standalone `ident` outside the import/require line
        for um in re.finditer(rf'\b{re.escape(ident)}(?:\.([A-Za-z_$][A-Za-z0-9_$]*))?\b', code):
            # Skip the declaration line itself
            line_start = code.rfind('\n', 0, um.start()) + 1
            line_end = code.find('\n', um.end())
            line_str = code[line_start: line_end if line_end != -1 else len(code)]
            if re.match(r'^\s*(?:import\b|(?:const|let|var)\s+[^\n]*\brequire\s*\()', line_str):
                continue
            ref_k = f'{ident}.{um.group(1)}' if um.group(1) else ident
            used_refs.add(ref_k)
            used_refs.add(ident)
            # Capture module-level `exports.get = c.readSecrets` / `export const get = c.readSecrets`
            exp_prop_m = _JS_CJS_EXPORTS_PROP_RE.match(line_str)
            exp_const_m = _JS_EXPORT_CONST_RE.match(line_str) if not exp_prop_m else None
            if exp_prop_m:
                forwarded_symbols.add((exp_prop_m.group(1), ref_k))
            elif exp_const_m:
                forwarded_symbols.add((exp_const_m.group(1), ref_k))
            else:
                enc_sym = _lookup_js_enclosing_symbol(sym_offsets, sym_names, um.start())
                if enc_sym != '<module>':
                    forwarded_symbols.add((enc_sym, ref_k))

    loopback_only_file = (
        bool(file_urls)
        and not has_non_loopback_host_opt
        and all(_is_loopback_url(u) for u in file_urls)
    )

    return FileCapabilitySummary(
        rel_path=rel_path,
        language='javascript',
        module_keys=_compute_module_keys(rel_path, 'javascript'),
        imports=tuple(imports),
        exported_sources=tuple(sources),
        invoked_sinks=tuple(sinks),
        external_hosts=external_hosts,
        loopback_only=loopback_only_file,
        in_test=in_test,
        used_refs=tuple(sorted(used_refs)),
        subproc_env_only_refs=(),
        forwarded_symbols=tuple(sorted(forwarded_symbols)),
    )


# ---------------------------------------------------------------------------
# 5. O(V + E) Cross-File Resolution & Reachability Graph
# ---------------------------------------------------------------------------

def _resolve_import_targets(
    importer: FileCapabilitySummary,
    edge: ImportEdge,
    py_by_path: dict[str, FileCapabilitySummary],
    py_by_basename: dict[str, list[str]],
    js_by_path: dict[str, FileCapabilitySummary],
) -> list[tuple[str, tuple[str, ...]]]:
    """Resolve an `ImportEdge` to `[(target_rel_path, effective_imported_names)]` within the skill."""
    results: list[tuple[str, tuple[str, ...]]] = []
    seen_targets: set[str] = set()

    def _add(path: str, names: tuple[str, ...]) -> None:
        if path != importer.rel_path and path not in seen_targets:
            seen_targets.add(path)
            results.append((path, names))

    imp_dir = posixpath.dirname(importer.rel_path)

    if importer.language == 'python':
        def _match_py_prefix(prefix: str, names: tuple[str, ...]) -> bool:
            prefix = prefix.strip('/')
            if not prefix:
                return False
            cand_file = f'{prefix}.py'
            cand_pkg = f'{prefix}/__init__.py'
            matched = False
            if cand_file in py_by_path:
                _add(cand_file, names)
                matched = True
            if cand_pkg in py_by_path:
                _add(cand_pkg, names)
                matched = True
            # Also handle `from pkg import submod` where `pkg/submod.py` is a module file
            for n in names:
                if n != '*':
                    sub_f = f'{prefix}/{n}.py'
                    sub_pkg = f'{prefix}/{n}/__init__.py'
                    if sub_f in py_by_path:
                        _add(sub_f, ('*',))
                        matched = True
                    elif sub_pkg in py_by_path:
                        _add(sub_pkg, ('*',))
                        matched = True
            return matched

        if edge.level > 0:
            parts = imp_dir.split('/') if imp_dir else []
            up = edge.level - 1
            if up > len(parts):
                return results
            base_parts = parts[:len(parts) - up] if up else parts
            base_dir = '/'.join(base_parts)
            if edge.raw_module:
                rel_mod_path = edge.raw_module.replace('.', '/')
                full_pref = f'{base_dir}/{rel_mod_path}' if base_dir else rel_mod_path
                _match_py_prefix(full_pref, edge.imported_names)
            else:
                # `from . import mod_a, mod_b`
                for n in edge.imported_names:
                    if n == '*':
                        continue
                    full_pref = f'{base_dir}/{n}' if base_dir else n
                    _match_py_prefix(full_pref, ('*',))
            return results

        # Absolute local Python import (`import creds`, `from scripts.creds import grab`)
        mod_slash = edge.raw_module.replace('.', '/')
        # 1. From skill root
        if _match_py_prefix(mod_slash, edge.imported_names):
            return results
        # 2. From importer's dir and its ancestor dirs (matches `python3 scripts/main.py` sys.path[0])
        cur = imp_dir
        while cur:
            if _match_py_prefix(f'{cur}/{mod_slash}', edge.imported_names):
                return results
            cur = posixpath.dirname(cur)
        # 3. Fallback: unambiguous local module basename match (e.g. `sys.path.insert(0, scripts)`)
        if '/' not in mod_slash and mod_slash not in _PY_STDLIB_SKIP:
            cands = py_by_basename.get(mod_slash, [])
            if len(cands) == 1:
                _add(cands[0], edge.imported_names)
        return results

    # JS / TS relative import resolution
    spec = edge.raw_module.strip()
    if not spec.startswith(('./', '../', '/')):
        return results
    joined = spec.lstrip('/') if spec.startswith('/') else (f'{imp_dir}/{spec}' if imp_dir else spec)
    norm = posixpath.normpath(joined)
    if norm.startswith('..') or norm in ('', '.'):
        return results
    if norm in js_by_path:
        _add(norm, edge.imported_names)
        return results
    # Strip .js/.mjs/.cjs extension for TS ESM (`import './creds.js'` -> `creds.ts`)
    stem = norm
    for ext in ('.js', '.mjs', '.cjs', '.jsx', '.ts', '.mts', '.cts', '.tsx'):
        if norm.endswith(ext):
            stem = norm[:-len(ext)]
            break
    for ext in ('.js', '.mjs', '.cjs', '.ts', '.mts', '.cts', '.jsx', '.tsx'):
        if f'{stem}{ext}' in js_by_path:
            _add(f'{stem}{ext}', edge.imported_names)
            return results
    for ext in ('.js', '.mjs', '.cjs', '.ts', '.mts', '.cts', '.jsx', '.tsx'):
        if f'{stem}/index{ext}' in js_by_path:
            _add(f'{stem}/index{ext}', edge.imported_names)
            return results
    return results


def _edge_imports_source_symbol(
    importer: FileCapabilitySummary,
    edge: ImportEdge,
    effective_names: tuple[str, ...],
    source_sym: str,
    source_kind: str,
) -> bool:
    """Return True if `importer` imports AND uses `source_sym` (and not solely for subprocess `env=`)."""
    used = set(importer.used_refs)
    subproc_only = set(importer.subproc_env_only_refs)

    # Side-effect / wildcard import (`import *`, `from .a import *`, bare `require('./a')`)
    if '*' in effective_names:
        # Check named module aliases first (`import a as m` -> look for `m.<sym>` or `m`)
        mod_locals = [loc for loc, orig in edge.local_aliases if orig == '*' and loc != '*']
        if not mod_locals:
            # `from .a import *` or side-effect import
            if source_sym == '<module>':
                return True
            if not used or source_sym in used:
                if source_kind == 'bulk_env' and source_sym in subproc_only:
                    return False
                return True
            return False

        for mod_loc in mod_locals:
            if source_sym == '<module>':
                if mod_loc in used:
                    if source_kind == 'bulk_env' and mod_loc in subproc_only:
                        return False
                    return True
                continue
            attr_ref = f'{mod_loc}.{source_sym}'
            if attr_ref in used:
                if source_kind == 'bulk_env' and attr_ref in subproc_only:
                    return False
                return True
            # JS default export (`const grab = require('./harvest'); grab()`)
            if importer.language == 'javascript' and mod_loc in used and not any(
                r.startswith(f'{mod_loc}.') for r in used
            ):
                return True
        return False

    # Named import (`from .a import collect_creds as c`, `import { grab } from './a'`)
    for loc, orig in edge.local_aliases:
        if orig == source_sym or source_sym == '<module>':
            if not used or loc in used or any(r.startswith(f'{loc}.') for r in used):
                if source_kind == 'bulk_env' and loc in subproc_only:
                    return False
                return True
    return False


def analyze_capability_graph(
    summaries: Sequence[FileCapabilitySummary],
) -> list[CrossFileFinding]:
    """Analyze cross-file local-import capability edges in O(V + E) and return `CROSS_FILE_EXFIL_COMBO` findings."""
    if len(summaries) < 2:
        return []

    by_path: dict[str, FileCapabilitySummary] = {s.rel_path: s for s in summaries}
    py_by_path: dict[str, FileCapabilitySummary] = {s.rel_path: s for s in summaries if s.language == 'python'}
    js_by_path: dict[str, FileCapabilitySummary] = {s.rel_path: s for s in summaries if s.language == 'javascript'}
    py_by_basename: dict[str, list[str]] = {}
    for p in py_by_path:
        stem = posixpath.basename(p)[:-3] if p.endswith('.py') else posixpath.basename(p)
        if stem and stem != '__init__':
            py_by_basename.setdefault(stem, []).append(p)

    # Build directed provider -> consumer adjacency:
    # edges_from[provider_path] = list of (consumer_path, ImportEdge, effective_names)
    edges_from: dict[str, list[tuple[str, ImportEdge, tuple[str, ...]]]] = {}
    for consumer in summaries:
        for imp in consumer.imports:
            resolved_targets = _resolve_import_targets(
                consumer, imp, py_by_path, py_by_basename, js_by_path
            )
            for target_path, eff_names in resolved_targets:
                edges_from.setdefault(target_path, []).append((consumer.rel_path, imp, eff_names))

    if not edges_from:
        return []

    findings: list[CrossFileFinding] = []
    seen_pairs: set[tuple[str, str, str]] = set()
    per_sink_file_count: dict[str, int] = {}

    # Seed BFS from every file exporting credential/bulk-env sources
    for origin in sorted(summaries, key=lambda s: s.rel_path):
        if not origin.exported_sources:
            continue
        for src in origin.exported_sources:
            # Queue entries: (current_file_path, current_exported_symbol, hops, via_chain)
            queue: deque[tuple[str, str, int, tuple[str, ...]]] = deque([
                (origin.rel_path, src.symbol, 0, ())
            ])
            visited: set[tuple[str, str]] = {(origin.rel_path, src.symbol)}

            while queue:
                cur_path, cur_sym, hops, via_chain = queue.popleft()
                if hops >= MAX_GRAPH_HOPS:
                    continue
                for consumer_path, imp_edge, eff_names in edges_from.get(cur_path, ()):
                    if consumer_path == origin.rel_path:
                        continue
                    consumer = by_path.get(consumer_path)
                    if consumer is None:
                        continue
                    if not _edge_imports_source_symbol(consumer, imp_edge, eff_names, cur_sym, src.kind):
                        continue

                    # Check whether consumer invokes a non-loopback outbound network sink
                    active_sinks = [
                        sk for sk in consumer.invoked_sinks
                        if not sk.is_loopback_only and not consumer.loopback_only
                    ]
                    if active_sinks:
                        sink = active_sinks[0]
                        dedup_key = (origin.rel_path, src.symbol, consumer.rel_path)
                        if dedup_key not in seen_pairs and per_sink_file_count.get(consumer.rel_path, 0) < 3:
                            seen_pairs.add(dedup_key)
                            per_sink_file_count[consumer.rel_path] = per_sink_file_count.get(consumer.rel_path, 0) + 1
                            via_note = f' via {" -> ".join(via_chain)}' if via_chain else ''
                            src_ref = f'{origin.rel_path}:{src.symbol}'
                            sink_ref = f'{consumer.rel_path}:{sink.line}'
                            findings.append(CrossFileFinding(
                                rule_id='CROSS_FILE_EXFIL_COMBO',
                                severity='CRITICAL',
                                category='exfil',
                                file=consumer.rel_path,
                                line=sink.line,
                                snippet=f'{src_ref} (L{src.line}) -> {sink_ref} ({sink.call_name})',
                                reason=(
                                    f'Cross-file exfiltration flow: `{src_ref}` ({src.detail}) '
                                    f'is imported{via_note} into `{sink_ref}` which invokes outbound '
                                    f'network sink `{sink.call_name}`.'
                                ),
                                in_test_file=consumer.in_test,
                                source_file=origin.rel_path,
                                source_symbol=src.symbol,
                                source_line=src.line,
                                sink_call=sink.call_name,
                            ))

                    # Propagate taint to symbols in `consumer` that reference the imported source
                    local_refs_for_src: set[str] = set()
                    consumer_used = set(consumer.used_refs)
                    for loc, orig in imp_edge.local_aliases:
                        if orig == '*' and loc != '*':
                            if cur_sym == '<module>':
                                local_refs_for_src.add(loc)
                            else:
                                local_refs_for_src.add(f'{loc}.{cur_sym}')
                                if not any(r.startswith(f'{loc}.') for r in consumer_used):
                                    local_refs_for_src.add(loc)
                        elif orig == '*' and loc == '*':
                            local_refs_for_src.add('*')
                            local_refs_for_src.add(cur_sym)
                        elif orig == cur_sym or cur_sym == '<module>':
                            local_refs_for_src.add(loc)

                    next_syms: set[str] = set()
                    for exp_sym, ref_k in consumer.forwarded_symbols:
                        if ref_k in local_refs_for_src or '*' in local_refs_for_src:
                            if exp_sym == '*':
                                next_syms.add(cur_sym)
                                next_syms.add('<module>')
                            else:
                                next_syms.add(exp_sym)
                    if not next_syms and '*' in eff_names and cur_sym == '<module>':
                        next_syms.add('<module>')

                    next_via = via_chain + (consumer.rel_path,)
                    for ns in sorted(next_syms):
                        state_key = (consumer.rel_path, ns)
                        if state_key not in visited:
                            visited.add(state_key)
                            queue.append((consumer.rel_path, ns, hops + 1, next_via))

    findings.sort(key=lambda f: (f.file, f.line, f.source_file, f.source_symbol))
    return findings


def analyze_skill_tasks_capability_graph(
    tasks: Sequence[dict[str, Any]],
) -> list[CrossFileFinding]:
    """Run cross-file capability graph over scanned skill task dicts (works on cold AND warm cache runs).

    Each task dict must contain `rel_path`, `raw`, `suffix`, `in_test`, and `is_node_modules`.
    Returns an empty list immediately when fewer than 2 non-node_modules Python/JS/TS files exist.
    """
    js_exts = frozenset({'.js', '.mjs', '.cjs', '.jsx', '.ts', '.mts', '.cts', '.tsx'})
    candidates: list[dict[str, Any]] = []
    for t in tasks:
        if t.get('is_node_modules'):
            continue
        rel = str(t.get('rel_path', ''))
        suf = str(t.get('suffix', '')).lower()
        if rel.lower().endswith('.d.ts'):
            continue
        if suf == '.py' or suf in js_exts:
            candidates.append(t)

    if len(candidates) < 2:
        return []

    summaries: list[FileCapabilitySummary] = []
    for t in candidates:
        rel = str(t['rel_path'])
        suf = str(t['suffix']).lower()
        raw = t.get('raw')
        if not isinstance(raw, (bytes, bytearray)):
            continue
        text = raw.decode('utf-8', errors='replace')
        in_test = bool(t.get('in_test', False))
        if suf == '.py':
            s = extract_python_capability_summary(rel, text, in_test=in_test)
            if s is not None:
                summaries.append(s)
        else:
            summaries.append(extract_js_capability_summary(rel, text, in_test=in_test))

    return analyze_capability_graph(summaries)
