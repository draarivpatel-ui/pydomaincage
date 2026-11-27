"""Protected brand, tenant, typosquat, and homograph similarity assessment."""
from __future__ import annotations

from typing import Any, Iterable, List, Optional, Tuple

from ._input import collect_bounded
from .domain import parse_domain
from .errors import ERROR_CODES as ERROR
from .errors import DomainCageError
from .model import ThreatAssessment, ThreatMatch
from .policy import STRICT_POLICY
from .scripts import confusable_skeleton

_MATCH_POLICY = STRICT_POLICY.replace(
    block_special_use=False,
    block_metadata=False,
    block_confusables=False,
    block_mixed_script=False,
    block_whole_script_confusable=False,
    block_joiner_abuse=False,
    enforce_allowlist=False,
)




def _canonical_pair(value: Any) -> Tuple[str, str]:
    result = parse_domain(value, _MATCH_POLICY)
    result.raise_if_invalid()
    if result.ascii is None or result.unicode is None:
        raise DomainCageError(ERROR["INVALID_INPUT"], "domain did not produce canonical forms")
    return result.ascii, result.unicode


def damerau_levenshtein(first: str, second: str, max_distance: Optional[int] = None) -> int:
    """Compute optimal string alignment Damerau-Levenshtein distance."""

    if first == second:
        return 0
    if max_distance is not None and abs(len(first) - len(second)) > max_distance:
        return max_distance + 1
    previous_previous = None
    previous = list(range(len(second) + 1))
    for i in range(1, len(first) + 1):
        current = [i] + [0] * len(second)
        row_minimum = current[0]
        for j in range(1, len(second) + 1):
            cost = 0 if first[i - 1] == second[j - 1] else 1
            current[j] = min(
                previous[j] + 1,
                current[j - 1] + 1,
                previous[j - 1] + cost,
            )
            if i > 1 and j > 1 and first[i - 1] == second[j - 2] and first[i - 2] == second[j - 1] and previous_previous is not None:
                current[j] = min(current[j], previous_previous[j - 2] + cost)
            row_minimum = min(row_minimum, current[j])
        if max_distance is not None and row_minimum > max_distance:
            return max_distance + 1
        previous_previous = previous
        previous = current
    return previous[-1]


def _domain_skeleton(ascii_domain: str) -> str:
    return confusable_skeleton(ascii_domain.lower())


def _label_skeletons(ascii_domain: str) -> Tuple[str, ...]:
    return tuple(confusable_skeleton(label) for label in ascii_domain.lower().split("."))


def _contains_label_sequence(haystack: Tuple[str, ...], needle: Tuple[str, ...]) -> bool:
    if not needle or len(needle) > len(haystack):
        return False
    for start in range(0, len(haystack) - len(needle) + 1):
        if haystack[start:start + len(needle)] == needle:
            return True
    return False


def _is_suffix_or_same(candidate_labels: Tuple[str, ...], protected_labels: Tuple[str, ...]) -> bool:
    if len(protected_labels) > len(candidate_labels):
        return False
    return candidate_labels[-len(protected_labels):] == protected_labels


def assess_threat(candidate: Any, protected_domains: Iterable[str], max_edit_distance: int = 2) -> ThreatAssessment:
    """Assess confusable, typosquat, and embedded-brand threats."""

    candidate_ascii, candidate_unicode = _canonical_pair(candidate)
    if isinstance(protected_domains, str):
        protected_items = (protected_domains,)
    else:
        try:
            iterator = iter(protected_domains)
        except TypeError:
            raise DomainCageError(ERROR["INVALID_INPUT"], "protected domains must be a string or bounded iterable of strings")
        protected_items, exceeded = collect_bounded(iterator, 1024)
        if exceeded:
            raise DomainCageError(ERROR["RESOURCE_LIMIT"], "protected domain list exceeds the assessment cap", details={"limit": 1024, "actual": "more than 1024"})
    if len(protected_items) > 1024:
        raise DomainCageError(ERROR["RESOURCE_LIMIT"], "protected domain list exceeds the assessment cap")
    if type(max_edit_distance) is not int or max_edit_distance < 0 or max_edit_distance > 10:
        raise DomainCageError(ERROR["INVALID_POLICY"], "max_edit_distance must be an integer from 0 to 10")

    candidate_labels = tuple(candidate_ascii.split("."))
    candidate_skeleton = _domain_skeleton(candidate_unicode)
    matches: List[ThreatMatch] = []
    seen = set()
    for protected_value in protected_items:
        protected_ascii, protected_unicode = _canonical_pair(protected_value)
        protected_labels = tuple(protected_ascii.split("."))
        if _is_suffix_or_same(candidate_labels, protected_labels):
            continue
        protected_skeleton = _domain_skeleton(protected_unicode)
        key = (protected_ascii, protected_skeleton)
        if key in seen:
            continue
        seen.add(key)
        if candidate_skeleton == protected_skeleton:
            matches.append(ThreatMatch(
                protected_ascii,
                "confusable",
                0,
                candidate_skeleton,
                protected_skeleton,
                "candidate visually folds to the protected domain skeleton",
            ))
            continue
        if _contains_label_sequence(candidate_labels, protected_labels):
            matches.append(ThreatMatch(
                protected_ascii,
                "brand_impersonation",
                None,
                candidate_skeleton,
                protected_skeleton,
                "candidate embeds the protected domain before an attacker-controlled suffix",
            ))
            continue
        distance = damerau_levenshtein(candidate_skeleton, protected_skeleton, max_edit_distance)
        if distance > max_edit_distance:
            primary_brand = protected_skeleton.split(".")[0]
            candidate_label_skeletons = _label_skeletons(candidate_unicode)
            embedded_brand = False
            for label_skeleton in candidate_label_skeletons:
                if primary_brand and len(primary_brand) >= 4 and primary_brand in label_skeleton:
                    embedded_brand = True
                    break
                if primary_brand and label_skeleton == primary_brand:
                    embedded_brand = True
                    break
            if embedded_brand:
                matches.append(ThreatMatch(
                    protected_ascii,
                    "brand_impersonation",
                    None,
                    candidate_skeleton,
                    protected_skeleton,
                    "candidate embeds the protected brand in an attacker-controlled domain",
                ))
                continue
        if distance <= max_edit_distance:
            matches.append(ThreatMatch(
                protected_ascii,
                "typosquat",
                distance,
                candidate_skeleton,
                protected_skeleton,
                "candidate is within the protected domain edit-distance threshold",
            ))
    return ThreatAssessment(candidate_ascii, tuple(matches))


def is_confusable_with(candidate: Any, protected_domain: Any) -> bool:
    """Return whether two valid domains share the same visual skeleton."""

    _candidate_ascii, candidate_unicode = _canonical_pair(candidate)
    _protected_ascii, protected_unicode = _canonical_pair(protected_domain)
    return _domain_skeleton(candidate_unicode) == _domain_skeleton(protected_unicode)
