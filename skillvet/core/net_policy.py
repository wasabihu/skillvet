"""Single source of truth for URL extraction, host normalization, loopback checks,
and bounded `*.surge.sh` staging-domain detection across skillvet.

Design constraints:
- Pure Python 3.9+ stdlib only (zero third-party dependencies).
- No heavy top-level imports (`urllib.parse` is imported lazily only when a URL
  candidate passes fast ASCII/regex prefilters, keeping `hook run` startup fast).
- Linear-time O(N) bounded regexes with literal prefilters (immune to ReDoS).
"""

from __future__ import annotations

import re

from . import LazyPattern

URL_RE = LazyPattern(
    r"https?://(?:\[[0-9a-fA-F:]+\])?[^\s\"'`<>)\]}]+",
    re.IGNORECASE,
)

# Bounded label length ({0,62}) + negative lookbehind prevents ReDoS and overlong labels,
# supports trailing DNS root dot (`drop.surge.sh.`), and rejects left-label spoofs
# (`drop.surge.sh.attacker.invalid`).
SURGE_SH_RE = LazyPattern(
    r"(?<![a-z0-9-])(?:https?://)?[a-z0-9][a-z0-9-]{0,62}\.surge\.sh\.?(?=$|[:/?#\s'\"`<>)\]},;|&])",
    re.IGNORECASE,
)

SURGE_SH_HOST_RE = LazyPattern(
    r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*surge\.sh\.?$",
    re.IGNORECASE,
)

# Strict loopback URL prefix check immune to subdomain spoofing (`localhost.evil.invalid`),
# userinfo spoofing (`localhost@evil.invalid`), and malformed ports.
LOOPBACK_URL_RE = LazyPattern(
    r"^https?://(?:localhost\.?|127(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}|\[::1\]|0\.0\.0\.0)"
    r"(?![.\-@])(?::\d{1,5})?(?=$|[/?#])",
    re.IGNORECASE,
)

LOOPBACK_PORT_RE = LazyPattern(
    r"^(?:\d{1,5}|\$(?:[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*(?:[:-][^}]*)?\}))$"
)

SCHEMELESS_HOST_RE = LazyPattern(
    r"^(?:(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\.?|"
    r"(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})"
    r"(?::\d{1,5})?(?:/[^\s]*)?$",
    re.IGNORECASE,
)

NON_HTTP_SCHEME_HOST_RE = LazyPattern(
    r"^(?:ftp|ftps|sftp|tftp|gopher|dict|scp)://([^/\s]+)",
    re.IGNORECASE,
)


def is_valid_ipv4(ip: str) -> bool:
    """Return True iff `ip` is a valid dotted-quad ASCII IPv4 address."""
    parts = ip.split(".")
    if len(parts) != 4:
        return False
    for part in parts:
        if not part or not part.isascii() or not part.isdigit():
            return False
        if int(part) > 255:
            return False
    return True


def normalize_host(host: str) -> str:
    """Normalize a hostname or IP literal (trim, strip IPv6 brackets, lowercase, strip trailing DNS dots).

    IPv4 literals with trailing dots (e.g. `127.0.0.1.`) are NOT stripped so callers
    can distinguish malformed IPv4 literals from valid DNS FQDNs like `localhost.`.
    """
    h = host.strip()
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    h = h.lower()
    if h and ":" not in h and h.endswith("."):
        stripped = h.rstrip(".")
        if not is_valid_ipv4(stripped):
            return stripped
    return h


def _has_ascii_ctl(s: str) -> bool:
    """Return True if `s` contains any ASCII C0 control char (incl. \\t, \\n, \\r, NUL) or DEL."""
    for ch in s:
        o = ord(ch)
        if o < 0x20 or o == 0x7F:
            return True
    return False


def _strip_ascii_ctl_and_space(s: str) -> str:
    return "".join(ch for ch in s if ord(ch) > 0x20 and ord(ch) != 0x7F)


def is_loopback_host(
    host: str,
    *,
    allow_unspecified: bool = False,
    allow_127_cidr: bool = True,
) -> bool:
    """Return True if `host` is a loopback address/hostname.

    Handles `localhost` (with optional single trailing DNS dot `localhost.`),
    IPv6 `::1` / `[::1]`, IPv4 `127.0.0.1` (or full `127.0.0.0/8` when
    `allow_127_cidr=True`), and optionally `0.0.0.0` when `allow_unspecified=True`.
    Rejects ASCII control characters (`\\t`, `\\n`, `\\r`, etc.) and embedded whitespace.
    """
    if not host or _has_ascii_ctl(host):
        return False
    raw = host.strip(" ")
    if not raw or any(ch.isspace() for ch in raw):
        return False
    if raw.startswith("[") and raw.endswith("]"):
        raw = raw[1:-1]
    low = raw.lower()
    if low == "::1":
        return True
    # Reject multiple trailing dots (e.g. `localhost..`) on allowlist checks
    if low.endswith(".."):
        return False
    if low in ("localhost", "localhost."):
        return True
    if allow_unspecified and low == "0.0.0.0":
        return True
    if low == "127.0.0.1":
        return True
    if allow_127_cidr and low.startswith("127.") and is_valid_ipv4(low):
        return True
    return False


def is_loopback_url(
    url: str,
    *,
    allow_unspecified: bool = False,
    allow_127_cidr: bool = True,
    allow_var_port: bool = False,
    strip_trailing_punct: bool = False,
) -> bool:
    """Strict loopback HTTP(S) URL check immune to subdomain/userinfo/port/control-char spoofing.

    Parameters
    ----------
    allow_unspecified:
        If True, treat `0.0.0.0` as loopback (used by runtime guard / history audit).
        Default False (strict for static scanner & safe-add).
    allow_127_cidr:
        If True (default), allow full IPv4 `127.0.0.0/8`; if False, allow `127.0.0.1` only.
    allow_var_port:
        If True, allow shell variable port suffixes such as `http://127.0.0.1:$PORT/ok`.
    strip_trailing_punct:
        If True, trim trailing prose punctuation (`,;:!?)` and sentence-ending `.` after path).
    """
    if not url or _has_ascii_ctl(url):
        return False
    cleaned = url.strip(" ")
    if strip_trailing_punct:
        cleaned = cleaned.rstrip(",;:!?)")
        if "/" in cleaned[8:]:
            cleaned = cleaned.rstrip(".")
    if not cleaned or any(ch.isspace() for ch in cleaned):
        return False

    low_head = cleaned[:8].lower()
    if not (low_head.startswith("http://") or low_head.startswith("https://")):
        return False

    if not allow_var_port:
        if not LOOPBACK_URL_RE.match(cleaned):
            return False
    else:
        low_all = cleaned.lower()
        if (
            "localhost" not in low_all
            and "127." not in low_all
            and "::1" not in low_all
            and (not allow_unspecified or "0.0.0.0" not in low_all)
        ):
            return False

    from urllib.parse import urlparse

    try:
        parsed = urlparse(cleaned)
    except ValueError:
        return False

    if parsed.scheme.lower() not in ("http", "https"):
        return False
    if parsed.username is not None or parsed.password is not None:
        return False

    netloc = parsed.netloc or ""
    if not netloc or "@" in netloc or "\\" in netloc:
        return False

    if netloc.startswith("["):
        rb = netloc.find("]")
        if rb == -1:
            return False
        host_raw = netloc[1:rb].lower()
        rest = netloc[rb + 1 :]
    else:
        host_raw, sep, port_str = netloc.partition(":")
        host_raw = host_raw.lower()
        rest = f":{port_str}" if sep else ""

    host = (parsed.hostname or "").lower()
    if not host or host != host_raw:
        return False

    if rest:
        if not rest.startswith(":"):
            return False
        port_part = rest[1:]
        if port_part.isascii() and port_part.isdigit():
            if len(port_part) > 5 or int(port_part) > 65535:
                return False
        elif allow_var_port:
            if not LOOPBACK_PORT_RE.match(port_part):
                return False
        else:
            return False

    return is_loopback_host(
        host_raw,
        allow_unspecified=allow_unspecified,
        allow_127_cidr=allow_127_cidr,
    )


def contains_surge_sh(text: str) -> bool:
    """Linear-time check for `*.surge.sh` (with O(N) literal short-circuit and trailing-dot support)."""
    if not text:
        return False
    if text.isascii() and "surge.sh" not in text.lower():
        return False
    return bool(SURGE_SH_RE.search(text))


def is_surge_sh_host(host: str, *, include_apex: bool = True) -> bool:
    """Return True if a parsed hostname is `*.surge.sh` (or apex `surge.sh` when `include_apex=True`)."""
    h = normalize_host(host)
    if not h:
        return False
    if "surge.sh" not in h:
        return False
    if h == "surge.sh":
        return include_apex
    return h.endswith(".surge.sh") and len(h) > len(".surge.sh")


def extract_urls(text: str) -> list[str]:
    """Extract all HTTP(S) URLs from `text` with a fast `://` short-circuit."""
    if not text or "://" not in text:
        return []
    return URL_RE.findall(text)


def extract_authority_host(authority: str) -> str:
    """Extract the host part from a schemeless `[userinfo@]host[:port][/path]` token."""
    netloc = authority.split("/", 1)[0]
    host_part = netloc.rsplit("@", 1)[-1]
    if host_part.startswith("["):
        return host_part.split("]", 1)[0].lstrip("[")
    return host_part.split(":", 1)[0]


def is_strict_loopback_target(
    tok: str,
    *,
    allow_unspecified: bool = False,
    allow_127_cidr: bool = True,
) -> bool:
    """Return True only when a fetch destination token is strictly a loopback URL or host."""
    if not tok or _has_ascii_ctl(tok):
        return False
    clean = tok.strip(" ").strip("\"'`")
    if not clean or any(ch.isspace() for ch in clean) or "$" in clean or "%" in clean:
        return False
    low = clean.lower()
    if low.startswith(("http://", "https://")):
        return is_loopback_url(
            clean,
            allow_unspecified=allow_unspecified,
            allow_127_cidr=allow_127_cidr,
        )
    if "://" in clean:
        return False
    authority = clean.split("/", 1)[0]
    if "@" in authority:
        return False
    host = extract_authority_host(authority)
    return is_loopback_host(
        host,
        allow_unspecified=allow_unspecified,
        allow_127_cidr=allow_127_cidr,
    )


def token_is_remote_target(
    tok: str,
    *,
    allow_unspecified: bool = True,
    allow_127_cidr: bool = True,
) -> bool:
    """Return True if a single fetch destination token targets a non-loopback host.

    Defends against WHATWG control-char/whitespace smuggling (e.g.
    `http://127.0.0.1:8080\\t@evil.com/p.sh` or `ht\\ttp://evil.com/p.sh`) by
    evaluating the entire token rather than only a whitespace-truncated `URL_RE` prefix.
    """
    clean = tok.strip(" ").strip("\"'")
    if not clean:
        return False

    has_ctl_or_ws = _has_ascii_ctl(clean) or any(ch.isspace() for ch in clean)
    collapsed = _strip_ascii_ctl_and_space(clean) if has_ctl_or_ws else clean
    if not collapsed:
        return False

    collapsed_low = collapsed.lower()
    if collapsed_low.startswith(("http://", "https://")):
        if has_ctl_or_ws:
            return True
        return not is_loopback_url(
            clean,
            allow_unspecified=allow_unspecified,
            allow_127_cidr=allow_127_cidr,
        )

    urls = extract_urls(collapsed)
    if urls:
        if has_ctl_or_ws and extract_urls(clean) != urls:
            return True
        return any(
            not is_loopback_url(
                u,
                allow_unspecified=allow_unspecified,
                allow_127_cidr=allow_127_cidr,
            )
            for u in urls
        )
    m_non_http = NON_HTTP_SCHEME_HOST_RE.match(collapsed)
    if m_non_http:
        if has_ctl_or_ws:
            return True
        host = extract_authority_host(m_non_http.group(1))
        return not is_loopback_host(
            host,
            allow_unspecified=allow_unspecified,
            allow_127_cidr=allow_127_cidr,
        )
    if collapsed.startswith((".", "/", "~", "$", "%", "-")):
        return False
    authority = collapsed.split("/", 1)[0]
    host_part = authority.rsplit("@", 1)[-1]
    host = extract_authority_host(host_part)
    if not has_ctl_or_ws and is_loopback_host(
        host,
        allow_unspecified=allow_unspecified,
        allow_127_cidr=allow_127_cidr,
    ):
        return False
    return bool(SCHEMELESS_HOST_RE.match(host_part))


__all__ = (
    "LOOPBACK_PORT_RE",
    "LOOPBACK_URL_RE",
    "NON_HTTP_SCHEME_HOST_RE",
    "SCHEMELESS_HOST_RE",
    "SURGE_SH_HOST_RE",
    "SURGE_SH_RE",
    "URL_RE",
    "contains_surge_sh",
    "extract_authority_host",
    "extract_urls",
    "is_loopback_host",
    "is_loopback_url",
    "is_strict_loopback_target",
    "is_surge_sh_host",
    "is_valid_ipv4",
    "normalize_host",
    "token_is_remote_target",
)
