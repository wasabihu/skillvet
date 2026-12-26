"""Shared component-by-component symlink containment checks for scanner and safe_add.

Walks every relative symlink segment strictly inside `root_real` instead of relying
on `posixpath.normpath` or OS `ntpath.realpath` (which lexically collapses `up/..`
before resolving intermediate directory symlinks). This catches:
  - absolute / UNC / drive-rooted symlinks
  - staging self-reference escapes (e.g. `backdoor -> ../skill` or `a/b/up/../skill`)
  - chained intermediate directory symlink escapes on both POSIX and Windows
  - Windows 8.3 short-path vs long-path mismatches and POSIX `/` symlink targets
  - symlink loops exceeding `max_hops`
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
import os
from pathlib import Path
import re
from typing import Optional

_WIN_ABS_OR_UNC_RE = re.compile(r"^(?:[A-Za-z]:|\\\\|//|\\\?\\)")
DEFAULT_MAX_SYMLINK_HOPS = 40


@dataclass(frozen=True)
class SymlinkContainmentResult:
    contained: bool
    escaped: bool
    is_loop: bool
    raw_target: str
    resolved_path: Optional[Path]
    reason: str


def is_absolute_link_target(raw_link: str) -> bool:
    """Return True if a symlink target is empty, absolute, UNC, or drive-qualified."""
    if not raw_link:
        return True
    if os.path.isabs(raw_link) or raw_link.startswith(("/", "\\")):
        return True
    return bool(_WIN_ABS_OR_UNC_RE.match(raw_link))


def check_contained_symlink(
    link_path: Path,
    root_real: Path,
    *,
    parent_rel: Optional[Path] = None,
    max_hops: int = DEFAULT_MAX_SYMLINK_HOPS,
) -> SymlinkContainmentResult:
    """Resolve `link_path` step-by-step and verify every hop stays inside `root_real`."""
    if "\x00" in str(link_path):
        return SymlinkContainmentResult(False, True, False, "", None, "null_byte")

    if parent_rel is None:
        try:
            parent_real = link_path.parent.resolve()
            parent_rel = parent_real.relative_to(root_real)
        except RuntimeError:
            return SymlinkContainmentResult(False, False, True, "", None, "loop")
        except (ValueError, OSError):
            return SymlinkContainmentResult(False, True, False, "", None, "parent_escape")

    base_parts: list[str] = [] if parent_rel == Path(".") else list(parent_rel.parts)
    if any(part in ("", ".", "..") for part in base_parts):
        return SymlinkContainmentResult(False, True, False, "", None, "parent_escape")

    try:
        raw_target = os.readlink(link_path)
    except OSError:
        return SymlinkContainmentResult(False, True, False, "", None, "readlink_error")

    if "\x00" in raw_target:
        return SymlinkContainmentResult(False, True, False, raw_target, None, "null_byte")

    if is_absolute_link_target(raw_target):
        return SymlinkContainmentResult(False, True, False, raw_target, None, "absolute")

    cur_parts = list(base_parts)
    queue: deque[str] = deque(raw_target.replace("\\", "/").split("/"))
    hops = 1
    is_junction_fn = getattr(os.path, "isjunction", None)

    while queue:
        seg = queue.popleft()
        if seg in ("", "."):
            continue
        if seg == "..":
            if not cur_parts:
                reason = "lexical_escape" if hops == 1 else "chained_escape"
                return SymlinkContainmentResult(False, True, False, raw_target, None, reason)
            cur_parts.pop()
            continue

        candidate = root_real.joinpath(*cur_parts, seg)
        try:
            if is_junction_fn is not None and is_junction_fn(candidate):
                return SymlinkContainmentResult(False, True, False, raw_target, None, "junction_escape")
            is_sym = candidate.is_symlink()
        except (OSError, ValueError):
            return SymlinkContainmentResult(False, True, False, raw_target, None, "stat_error")

        if is_sym:
            hops += 1
            if hops > max_hops:
                return SymlinkContainmentResult(False, False, True, raw_target, None, "loop")
            try:
                hop_target = os.readlink(candidate)
            except OSError:
                return SymlinkContainmentResult(False, True, False, raw_target, None, "readlink_error")
            if "\x00" in hop_target or is_absolute_link_target(hop_target):
                return SymlinkContainmentResult(False, True, False, raw_target, None, "chained_escape")
            next_segs = hop_target.replace("\\", "/").split("/")
            queue.extendleft(reversed(next_segs))
            continue

        if os.name == "nt":
            try:
                if candidate.exists():
                    candidate.resolve().relative_to(root_real)
            except RuntimeError:
                return SymlinkContainmentResult(False, False, True, raw_target, None, "loop")
            except (ValueError, OSError):
                return SymlinkContainmentResult(False, True, False, raw_target, None, "junction_escape")

        cur_parts.append(seg)

    final_candidate = root_real.joinpath(*cur_parts) if cur_parts else root_real
    try:
        if final_candidate.exists():
            final_real = final_candidate.resolve()
            final_real.relative_to(root_real)
        else:
            final_candidate.relative_to(root_real)
    except RuntimeError:
        return SymlinkContainmentResult(False, False, True, raw_target, None, "loop")
    except (ValueError, OSError):
        return SymlinkContainmentResult(False, True, False, raw_target, None, "junction_escape")

    return SymlinkContainmentResult(True, False, False, raw_target, final_candidate, "ok")
