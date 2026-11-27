"""Label boundary safe exact, suffix, and one-label wildcard matching primitives."""
from __future__ import annotations


def split_labels(ascii_domain: str) -> tuple:
    return tuple(ascii_domain.split(".")) if ascii_domain else ()


def exact_match(ascii_host: str, ascii_pattern: str) -> bool:
    return ascii_host.lower() == ascii_pattern.lower()


def suffix_match(ascii_host: str, ascii_suffix: str) -> bool:
    """Match only a proper subdomain suffix, never a string suffix."""

    host = ascii_host.lower()
    suffix = ascii_suffix.lower()
    return host.endswith("." + suffix)


def one_label_wildcard_match(ascii_host: str, wildcard_pattern: str) -> bool:
    """Match a strict star-dot pattern against exactly one leftmost label."""

    if not wildcard_pattern.startswith("*."):
        return False
    parent = wildcard_pattern[2:].lower()
    host_labels = split_labels(ascii_host.lower())
    parent_labels = split_labels(parent)
    if len(host_labels) != len(parent_labels) + 1:
        return False
    return host_labels[1:] == parent_labels and bool(host_labels[0])


def allowlist_pattern_match(ascii_host: str, pattern: str) -> bool:
    """Match exact, leading-dot suffix, or star-dot one-label patterns."""

    host = ascii_host.lower()
    candidate = pattern.lower()
    if candidate.startswith("*."):
        return one_label_wildcard_match(host, candidate)
    if candidate.startswith("."):
        return suffix_match(host, candidate[1:])
    return exact_match(host, candidate)
