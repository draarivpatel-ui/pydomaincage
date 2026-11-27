"""RFC 6125 and RFC 9525 style TLS wildcard and safe allowlist matching."""
from __future__ import annotations

from typing import Any, Iterable

from ._input import coerce_text, collect_bounded
from .domain import normalize_domain
from .errors import ERROR_CODES as ERROR
from .errors import DomainCageError
from .policy import STRICT_POLICY, resolve_policy
from .suffix import allowlist_pattern_match, one_label_wildcard_match

_WILDCARD_MAX_BYTES = 1024
_WILDCARD_MAX_CHARS = 260


def _match_policy(policy: Any = None):
    resolved = STRICT_POLICY if policy is None else resolve_policy(policy)
    return resolved.replace(
        block_special_use=False,
        block_metadata=False,
        block_confusables=False,
        block_mixed_script=False,
        block_whole_script_confusable=False,
        block_joiner_abuse=False,
        enforce_allowlist=False,
    )


_COMMON_CCTLD_SECOND_LEVELS = frozenset({
    "ac", "co", "com", "edu", "go", "gov", "mil", "ne", "net", "nic", "or", "org",
})

_KNOWN_PUBLIC_SUFFIXES = frozenset({
    "co.uk", "org.uk", "ac.uk", "gov.uk", "net.uk", "sch.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.nz", "org.nz", "net.nz", "ac.nz", "govt.nz",
    "co.jp", "or.jp", "ne.jp", "ac.jp", "go.jp",
    "com.br", "net.br", "org.br", "gov.br",
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn",
    "co.in", "net.in", "org.in", "gov.in", "ac.in",
    "co.kr", "or.kr", "ne.kr", "go.kr", "ac.kr",
    "com.mx", "org.mx", "gob.mx", "edu.mx",
    "com.sg", "net.sg", "org.sg", "gov.sg", "edu.sg",
    "co.za", "org.za", "net.za", "gov.za", "ac.za",
    "com.hk", "org.hk", "net.hk", "gov.hk", "edu.hk",
    "com.tw", "org.tw", "net.tw", "gov.tw", "edu.tw",
})


def _normalize_for_match(value: Any, policy: Any = None) -> str:
    return normalize_domain(value, _match_policy(policy))


def _is_public_suffix_parent(parent: str) -> bool:
    labels = parent.split(".")
    if len(labels) < 2:
        return True
    if parent in _KNOWN_PUBLIC_SUFFIXES:
        return True
    if len(labels) == 2 and len(labels[-1]) == 2 and labels[0] in _COMMON_CCTLD_SECOND_LEVELS:
        return True
    return False


def validate_tls_wildcard_pattern(pattern: Any, policy: Any = None) -> str:
    """Validate and normalize a strict star-dot TLS wildcard pattern."""

    resolved = _match_policy(policy)
    text = coerce_text(pattern, min(_WILDCARD_MAX_BYTES, resolved.max_input_bytes), "wildcard pattern")
    if len(text) > _WILDCARD_MAX_CHARS:
        raise DomainCageError(ERROR["INPUT_TOO_LARGE"], "wildcard pattern exceeds the input cap")
    if not text.startswith("*."):
        raise DomainCageError(ERROR["WILDCARD_INVALID"], "TLS wildcard must be the complete leftmost star label")
    if text.count("*") != 1:
        raise DomainCageError(ERROR["WILDCARD_INVALID"], "TLS wildcard pattern must contain exactly one wildcard")
    parent_text = text[2:]
    if not parent_text or parent_text.startswith(".") or parent_text.endswith("."):
        raise DomainCageError(ERROR["WILDCARD_INVALID"], "TLS wildcard parent suffix is empty or malformed")
    if parent_text.startswith("xn--*") or "xn--*" in parent_text:
        raise DomainCageError(ERROR["WILDCARD_INVALID"], "IDNA partial wildcard forms are forbidden")
    try:
        parent = _normalize_for_match(parent_text, resolved)
    except Exception as error:
        if isinstance(error, DomainCageError):
            raise DomainCageError(ERROR["WILDCARD_INVALID"], "TLS wildcard parent suffix is not a valid hostname", details={"cause": error.code})
        raise
    parent_labels = parent.split(".")
    if len(parent_labels) < 2:
        raise DomainCageError(ERROR["PUBLIC_SUFFIX_WILDCARD"], "wildcards on single-label or top-level namespaces are forbidden")
    if _is_public_suffix_parent(parent):
        raise DomainCageError(ERROR["PUBLIC_SUFFIX_WILDCARD"], "wildcards on public suffixes are forbidden")
    return "*." + parent


def match_tls_wildcard(pattern: Any, hostname: Any, policy: Any = None) -> bool:
    """Return whether a validated TLS wildcard matches exactly one label."""

    resolved = _match_policy(policy)
    normalized_pattern = validate_tls_wildcard_pattern(pattern, resolved)
    host = _normalize_for_match(hostname, resolved)
    return one_label_wildcard_match(host, normalized_pattern)


def matches_allowlist(hostname: Any, patterns: Iterable[str], policy: Any = None) -> bool:
    """Match exact, leading-dot suffix, and star-dot entries on label boundaries.

    Exact entries match only the exact host. A leading dot entry matches proper
    subdomains only. A star-dot entry follows strict one-label TLS wildcard
    semantics. String suffix confusion such as ``notexample.com`` never matches
    ``example.com``.
    """

    resolved = _match_policy(policy)
    host = normalize_domain(hostname, resolved)
    if isinstance(patterns, str):
        items = (patterns,)
    else:
        try:
            iterator = iter(patterns)
        except TypeError:
            raise DomainCageError(ERROR["INVALID_INPUT"], "allowlist patterns must be a string or bounded iterable of strings")
        items, exceeded = collect_bounded(iterator, 1024)
        if exceeded:
            raise DomainCageError(ERROR["RESOURCE_LIMIT"], "allowlist exceeds the entry cap", details={"limit": 1024, "actual": "more than 1024"})
    if len(items) > 1024:
        raise DomainCageError(ERROR["RESOURCE_LIMIT"], "allowlist exceeds the entry cap")
    for pattern in items:
        if type(pattern) is not str or not pattern or len(pattern) > 260:
            raise DomainCageError(ERROR["ALLOWLIST_INVALID"], "allowlist entries must be non-empty bounded strings")
        if "*" in pattern:
            normalized_pattern = validate_tls_wildcard_pattern(pattern, resolved)
        elif pattern.startswith("."):
            suffix_text = pattern[1:]
            if not suffix_text:
                raise DomainCageError(ERROR["ALLOWLIST_INVALID"], "leading-dot allowlist suffix is empty")
            normalized_pattern = "." + _normalize_for_match(suffix_text, resolved)
        else:
            if "*" in pattern:
                raise DomainCageError(ERROR["ALLOWLIST_INVALID"], "partial-label allowlist wildcards are forbidden")
            normalized_pattern = _normalize_for_match(pattern, resolved)
        if allowlist_pattern_match(host, normalized_pattern):
            return True
    return False
