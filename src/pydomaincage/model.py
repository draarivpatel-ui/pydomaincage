"""Immutable public result objects for pydomaincage."""
from __future__ import annotations

import dataclasses
from dataclasses import dataclass, field
from typing import Any, Mapping, Optional, Tuple

from ._immutable import deep_freeze, harden_frozen_dataclass
from .errors import DomainCageError


def _require_string(name: str, value: str, allow_empty: bool = False) -> str:
    if type(value) is not str or (not allow_empty and not value):
        raise TypeError(name + " must be a non-empty string" if not allow_empty else name + " must be a string")
    return value


def _string_tuple(name: str, value: Tuple[str, ...]) -> Tuple[str, ...]:
    if not isinstance(value, tuple):
        value = tuple(value)
    for item in value:
        if type(item) is not str:
            raise TypeError(name + " entries must be strings")
    return value


@harden_frozen_dataclass
@dataclass(frozen=True)
class Finding:
    """One machine readable security or validation finding."""

    code: str
    message: str
    severity: str = "error"
    offset: Optional[int] = None
    details: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "code", _require_string("code", self.code))
        object.__setattr__(self, "message", _require_string("message", self.message))
        if self.severity not in ("info", "warning", "error"):
            raise ValueError("severity must be info, warning, or error")
        if self.offset is not None and (type(self.offset) is not int or self.offset < 0):
            raise ValueError("offset must be a non-negative integer or None")
        object.__setattr__(self, "details", deep_freeze(dict(self.details)))

    def to_dict(self) -> dict:
        return {
            "code": self.code,
            "message": self.message,
            "severity": self.severity,
            "offset": self.offset,
            "details": dict(self.details),
        }


@harden_frozen_dataclass
@dataclass(frozen=True)
class LabelAnalysis:
    """Script and confusable analysis for one Unicode label."""

    label: str
    scripts: Tuple[str, ...]
    skeleton: str
    ascii_lookalike: bool
    mixed_script: bool
    whole_script_latin_confusable: bool
    visually_latin: bool
    joiner_findings: Tuple[Finding, ...]
    confusable: bool

    def __post_init__(self) -> None:
        object.__setattr__(self, "label", _require_string("label", self.label, allow_empty=True))
        object.__setattr__(self, "scripts", _string_tuple("scripts", tuple(self.scripts)))
        object.__setattr__(self, "skeleton", _require_string("skeleton", self.skeleton, allow_empty=True))
        for name in ("ascii_lookalike", "mixed_script", "whole_script_latin_confusable", "visually_latin", "confusable"):
            if type(getattr(self, name)) is not bool:
                raise TypeError(name + " must be a boolean")
        object.__setattr__(self, "joiner_findings", tuple(self.joiner_findings))

    def to_dict(self) -> dict:
        return {
            "label": self.label,
            "scripts": list(self.scripts),
            "skeleton": self.skeleton,
            "ascii_lookalike": self.ascii_lookalike,
            "mixed_script": self.mixed_script,
            "whole_script_latin_confusable": self.whole_script_latin_confusable,
            "visually_latin": self.visually_latin,
            "joiner_findings": [item.to_dict() for item in self.joiner_findings],
            "confusable": self.confusable,
        }


@harden_frozen_dataclass
@dataclass(frozen=True)
class DomainParseResult:
    """Result of parsing and auditing one hostname."""

    original: str
    ascii: Optional[str]
    unicode: Optional[str]
    labels: Tuple[str, ...]
    unicode_labels: Tuple[str, ...]
    ok: bool
    findings: Tuple[Finding, ...]
    trailing_dot: bool = False
    ip_literal: bool = False
    ip_canonical: Optional[str] = None
    special_use: Optional[str] = None
    metadata: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "original", _require_string("original", self.original, allow_empty=True))
        for name in ("ascii", "unicode", "ip_canonical", "special_use"):
            value = getattr(self, name)
            if value is not None and type(value) is not str:
                raise TypeError(name + " must be a string or None")
        object.__setattr__(self, "labels", _string_tuple("labels", tuple(self.labels)))
        object.__setattr__(self, "unicode_labels", _string_tuple("unicode_labels", tuple(self.unicode_labels)))
        object.__setattr__(self, "findings", tuple(self.findings))
        for finding in self.findings:
            if not isinstance(finding, Finding):
                raise TypeError("findings entries must be Finding objects")
        for name in ("ok", "trailing_dot", "ip_literal", "metadata"):
            if type(getattr(self, name)) is not bool:
                raise TypeError(name + " must be a boolean")

    @property
    def errors(self) -> Tuple[Finding, ...]:
        return tuple(item for item in self.findings if item.severity == "error")

    def first_error(self) -> Optional[Finding]:
        errors = self.errors
        return errors[0] if errors else None

    def raise_if_invalid(self) -> None:
        finding = self.first_error()
        if finding is not None:
            raise DomainCageError(finding.code, finding.message, finding.offset, finding.details)

    def to_dict(self) -> dict:
        return {
            "original": self.original,
            "ascii": self.ascii,
            "unicode": self.unicode,
            "labels": list(self.labels),
            "unicode_labels": list(self.unicode_labels),
            "ok": self.ok,
            "findings": [item.to_dict() for item in self.findings],
            "trailing_dot": self.trailing_dot,
            "ip_literal": self.ip_literal,
            "ip_canonical": self.ip_canonical,
            "special_use": self.special_use,
            "metadata": self.metadata,
        }


@harden_frozen_dataclass
@dataclass(frozen=True)
class HostHeaderResult:
    """Result of auditing one HTTP Host or authority value."""

    original: str
    host: Optional[str]
    port: Optional[int]
    normalized_host: Optional[str]
    ok: bool
    findings: Tuple[Finding, ...]

    def __post_init__(self) -> None:
        object.__setattr__(self, "original", _require_string("original", self.original, allow_empty=True))
        for name in ("host", "normalized_host"):
            value = getattr(self, name)
            if value is not None and type(value) is not str:
                raise TypeError(name + " must be a string or None")
        if self.port is not None and (type(self.port) is not int or self.port < 1 or self.port > 65535):
            raise TypeError("port must be an integer from 1 to 65535 or None")
        if type(self.ok) is not bool:
            raise TypeError("ok must be a boolean")
        object.__setattr__(self, "findings", tuple(self.findings))

    def to_dict(self) -> dict:
        return {
            "original": self.original,
            "host": self.host,
            "port": self.port,
            "normalized_host": self.normalized_host,
            "ok": self.ok,
            "findings": [item.to_dict() for item in self.findings],
        }


@harden_frozen_dataclass
@dataclass(frozen=True)
class ThreatMatch:
    """One protected domain similarity or impersonation match."""

    protected: str
    kind: str
    distance: Optional[int]
    candidate_skeleton: str
    protected_skeleton: str
    detail: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "protected", _require_string("protected", self.protected))
        if self.kind not in ("confusable", "typosquat", "brand_impersonation"):
            raise ValueError("unknown threat match kind")
        if self.distance is not None and (type(self.distance) is not int or self.distance < 0):
            raise TypeError("distance must be a non-negative integer or None")
        object.__setattr__(self, "candidate_skeleton", _require_string("candidate_skeleton", self.candidate_skeleton, allow_empty=True))
        object.__setattr__(self, "protected_skeleton", _require_string("protected_skeleton", self.protected_skeleton, allow_empty=True))
        object.__setattr__(self, "detail", _require_string("detail", self.detail))

    def to_dict(self) -> dict:
        return {
            "protected": self.protected,
            "kind": self.kind,
            "distance": self.distance,
            "candidate_skeleton": self.candidate_skeleton,
            "protected_skeleton": self.protected_skeleton,
            "detail": self.detail,
        }


@harden_frozen_dataclass
@dataclass(frozen=True)
class ThreatAssessment:
    """All protected domain threats found for one candidate."""

    candidate: str
    matches: Tuple[ThreatMatch, ...]

    def __post_init__(self) -> None:
        object.__setattr__(self, "candidate", _require_string("candidate", self.candidate))
        object.__setattr__(self, "matches", tuple(self.matches))
        for match in self.matches:
            if not isinstance(match, ThreatMatch):
                raise TypeError("matches entries must be ThreatMatch objects")

    @property
    def suspicious(self) -> bool:
        return bool(self.matches)

    def to_dict(self) -> dict:
        return {"candidate": self.candidate, "suspicious": self.suspicious, "matches": [item.to_dict() for item in self.matches]}


@harden_frozen_dataclass
@dataclass(frozen=True)
class IpLiteralInfo:
    """Classification for an IPv4 or IPv6 literal candidate."""

    is_ip_literal: bool
    version: int
    canonical: Optional[str]
    bracketed: bool
    ambiguous: bool
    invalid: bool
    forms: Tuple[str, ...] = ()

    def __post_init__(self) -> None:
        for name in ("is_ip_literal", "bracketed", "ambiguous", "invalid"):
            if type(getattr(self, name)) is not bool:
                raise TypeError(name + " must be a boolean")
        if self.version not in (0, 4, 6):
            raise ValueError("version must be 0, 4, or 6")
        if self.canonical is not None and type(self.canonical) is not str:
            raise TypeError("canonical must be a string or None")
        object.__setattr__(self, "forms", _string_tuple("forms", tuple(self.forms)))

    def to_dict(self) -> dict:
        return {
            "is_ip_literal": self.is_ip_literal,
            "version": self.version,
            "canonical": self.canonical,
            "bracketed": self.bracketed,
            "ambiguous": self.ambiguous,
            "invalid": self.invalid,
            "forms": list(self.forms),
        }
