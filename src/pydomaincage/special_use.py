"""RFC and de facto special-use, internal, reverse DNS, and metadata name classification."""
from __future__ import annotations

from typing import Optional, Tuple

_SUFFIX_ENTRIES = (
    ("localhost", "internal", "RFC 6761 localhost name"),
    ("local", "internal", "multicast DNS or local namespace"),
    ("internal", "internal", "internal-use pseudo TLD"),
    ("home.arpa", "internal", "RFC 8375 home network namespace"),
    ("corp", "internal", "common enterprise internal TLD"),
    ("lan", "internal", "common LAN internal TLD"),
    ("home", "internal", "common home-network TLD"),
    ("localdomain", "internal", "common resolver local domain"),
    ("intranet", "internal", "internal-use pseudo TLD"),
    ("private", "internal", "private-use pseudo TLD"),
    ("invalid", "special-use", "RFC 2606 invalid namespace"),
    ("test", "special-use", "RFC 6761 test namespace"),
    ("example", "documentation", "RFC 6761 example namespace"),
    ("onion", "special-use", "RFC 7686 Tor onion service namespace"),
    ("i2p", "special-use", "I2P overlay network namespace"),
    ("alt", "special-use", "RFC 9476 alternative namespace"),
    ("in-addr.arpa", "reverse-dns", "IPv4 reverse DNS namespace"),
    ("ip6.arpa", "reverse-dns", "IPv6 reverse DNS namespace"),
)

_EXACT_ENTRIES = (
    ("metadata", "metadata", "cloud metadata hostname"),
    ("instance-data", "metadata", "cloud metadata hostname"),
    ("metadata.google.internal", "metadata", "Google Cloud metadata hostname"),
    ("metadata.azure.internal", "metadata", "Azure metadata hostname"),
    ("metadata.tencentyun.com", "metadata", "Tencent Cloud metadata hostname"),
    ("metadata.packet.net", "metadata", "Packet metadata hostname"),
    ("example.com", "documentation", "RFC 2606 documentation domain"),
    ("example.net", "documentation", "RFC 2606 documentation domain"),
    ("example.org", "documentation", "RFC 2606 documentation domain"),
)

SPECIAL_USE_SUFFIXES = tuple(entry[0] for entry in _SUFFIX_ENTRIES)
SPECIAL_USE_EXACT_NAMES = tuple(entry[0] for entry in _EXACT_ENTRIES)
_EXACT_MAP = dict((entry[0], entry[1:]) for entry in _EXACT_ENTRIES)


def _matches_name(ascii_domain: str, name: str) -> bool:
    return ascii_domain == name or ascii_domain.endswith("." + name)


def classify_special_use(ascii_domain: str) -> Optional[dict]:
    if type(ascii_domain) is not str or not ascii_domain:
        return None
    ascii_name = ascii_domain.lower()
    if ascii_name.endswith("."):
        ascii_name = ascii_name[:-1]
    exact = _EXACT_MAP.get(ascii_name)
    if exact is not None:
        kind, reason = exact
        return {
            "special_use": True,
            "kind": kind,
            "matched": ascii_name,
            "reason": reason,
            "exact": True,
            "internal": kind in ("internal", "metadata", "reverse-dns"),
            "metadata": kind == "metadata",
            "documentation": kind == "documentation",
        }
    best = None
    for name, kind, reason in _SUFFIX_ENTRIES:
        if _matches_name(ascii_name, name) and (best is None or len(name) > len(best[0])):
            best = (name, kind, reason)
    if best is None:
        return None
    name, kind, reason = best
    return {
        "special_use": True,
        "kind": kind,
        "matched": name,
        "reason": reason,
        "exact": ascii_name == name,
        "internal": kind in ("internal", "metadata", "reverse-dns"),
        "metadata": kind == "metadata",
        "documentation": kind == "documentation",
    }


def is_special_use_domain(ascii_domain: str) -> bool:
    return classify_special_use(ascii_domain) is not None


def is_internal_domain(ascii_domain: str) -> bool:
    result = classify_special_use(ascii_domain)
    return bool(result and result["internal"])


def is_metadata_hostname(ascii_domain: str) -> bool:
    result = classify_special_use(ascii_domain)
    return bool(result and result["metadata"])
