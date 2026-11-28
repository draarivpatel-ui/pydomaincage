"""Versioned embedded Public Suffix List snapshot and matcher."""
from __future__ import annotations

from functools import lru_cache
from importlib import resources
from typing import FrozenSet, Tuple

from .errors import ERROR_CODES as ERROR
from .errors import DomainCageError

PUBLIC_SUFFIX_SNAPSHOT_VERSION = "2026-11-28_07-14-22_UTC"
PUBLIC_SUFFIX_SNAPSHOT_COMMIT = "a2d308560551fc115bc1ffcac4f68992748012c4"
PUBLIC_SUFFIX_SNAPSHOT_SOURCE = "https://publicsuffix.org/list/public_suffix_list.dat"
_RESOURCE_NAME = "public_suffixes.dat"


def _snapshot_error(detail: str) -> DomainCageError:
    return DomainCageError(ERROR["INVALID_INPUT"], "embedded public suffix snapshot is invalid or unavailable: " + detail)


@lru_cache(maxsize=1)
def _snapshot() -> Tuple[FrozenSet[str], FrozenSet[str], FrozenSet[str]]:
    try:
        text = resources.files(__package__).joinpath(_RESOURCE_NAME).read_text(encoding="ascii")
    except Exception as error:
        raise _snapshot_error(type(error).__name__) from error
    exact = set()
    wildcard = set()
    exception = set()
    version_seen = False
    commit_seen = False
    for line_number, line in enumerate(text.splitlines(), 1):
        if not line:
            continue
        if line.startswith("#"):
            if line == "# Version: " + PUBLIC_SUFFIX_SNAPSHOT_VERSION:
                version_seen = True
            if line == "# Commit: " + PUBLIC_SUFFIX_SNAPSHOT_COMMIT:
                commit_seen = True
            continue
        if any(ord(char) > 0x7F or ord(char) < 0x21 or char in " \t" for char in line):
            raise _snapshot_error("invalid character at line " + str(line_number))
        if line.startswith("!"):
            exception.add(line[1:])
        elif line.startswith("*."):
            wildcard.add(line[2:])
        else:
            exact.add(line)
    if not version_seen or not commit_seen:
        raise _snapshot_error("version metadata mismatch")
    if len(exact) < 9000 or len(wildcard) < 300 or len(exception) < 8:
        raise _snapshot_error("rule count is below the expected snapshot floor")
    return frozenset(exact), frozenset(wildcard), frozenset(exception)


def public_suffix_length(ascii_domain: str) -> int:
    """Return the label length of the public suffix for an ASCII domain."""

    labels = tuple(ascii_domain.lower().split("."))
    if not labels or any(not label for label in labels):
        return 0
    exact, wildcard, exception = _snapshot()
    best_length = 1
    exception_length = 0
    for size in range(1, len(labels) + 1):
        candidate = ".".join(labels[-size:])
        if candidate in exact:
            best_length = max(best_length, size)
        if candidate in exception:
            exception_length = max(exception_length, size)
        if size > 1:
            wildcard_base = ".".join(labels[-(size - 1):])
            if wildcard_base in wildcard:
                best_length = max(best_length, size)
    if exception_length and exception_length >= best_length:
        return max(1, exception_length - 1)
    return best_length


def is_public_suffix(ascii_domain: str) -> bool:
    """Return whether the complete ASCII domain is a public suffix."""

    labels = tuple(ascii_domain.lower().split("."))
    return bool(labels) and all(labels) and public_suffix_length(ascii_domain) == len(labels)
