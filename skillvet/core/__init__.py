"""Shared zero-dependency core primitives for skillvet.

Keep this package `__init__` minimal so `skillvet hook run` cold startup never
eagerly imports `capability_graph`, `urllib`, `ast`, `sqlite3`, `typing`,
`shlex`, or `pathlib`.
"""

from __future__ import annotations

import re
import sys


class LazyPattern:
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

    def subn(self, repl: Any, string: str, count: int = 0) -> tuple[str, int]:
        return self._get().subn(repl, string, count)

    def split(self, string: str, maxsplit: int = 0) -> list[Any]:
        return self._get().split(string, maxsplit)

    @property
    def pattern(self) -> str:
        return self._pat

    @property
    def flags(self) -> int:
        return self._get().flags


_LazyPattern = LazyPattern

__all__ = (
    "LazyPattern",
    "_LazyPattern",
    "net_policy",
    "shell_parser",
)
