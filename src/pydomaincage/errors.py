"""Typed errors and stable machine readable codes for pydomaincage."""
from __future__ import annotations

from types import MappingProxyType
from typing import Any, Dict, Mapping, Optional

PYDOMAINCAGE_ERROR_CODES: Dict[str, str] = {
    "INVALID_INPUT": "PYDOMAINCAGE_INVALID_INPUT",
    "INVALID_POLICY": "PYDOMAINCAGE_INVALID_POLICY",
    "INVALID_UTF8": "PYDOMAINCAGE_INVALID_UTF8",
    "INVALID_UNICODE": "PYDOMAINCAGE_INVALID_UNICODE",
    "UNPAIRED_SURROGATE": "PYDOMAINCAGE_UNPAIRED_SURROGATE",
    "INPUT_TOO_LARGE": "PYDOMAINCAGE_INPUT_TOO_LARGE",
    "EMPTY_DOMAIN": "PYDOMAINCAGE_EMPTY_DOMAIN",
    "EMPTY_LABEL": "PYDOMAINCAGE_EMPTY_LABEL",
    "LABEL_TOO_LONG": "PYDOMAINCAGE_LABEL_TOO_LONG",
    "DOMAIN_TOO_LONG": "PYDOMAINCAGE_DOMAIN_TOO_LONG",
    "TOO_MANY_LABELS": "PYDOMAINCAGE_TOO_MANY_LABELS",
    "INVALID_CHARACTER": "PYDOMAINCAGE_INVALID_CHARACTER",
    "INVISIBLE_CHARACTER": "PYDOMAINCAGE_INVISIBLE_CHARACTER",
    "INVISIBLE_JOINER": "PYDOMAINCAGE_INVISIBLE_JOINER",
    "BIDI_CHARACTER": "PYDOMAINCAGE_BIDI_CHARACTER",
    "BIDI_RULE": "PYDOMAINCAGE_BIDI_RULE",
    "WHITESPACE": "PYDOMAINCAGE_WHITESPACE",
    "CONTROL_CHARACTER": "PYDOMAINCAGE_CONTROL_CHARACTER",
    "DOT_VARIANT": "PYDOMAINCAGE_DOT_VARIANT",
    "TRAILING_DOT": "PYDOMAINCAGE_TRAILING_DOT",
    "HYPHEN_POSITION": "PYDOMAINCAGE_HYPHEN_POSITION",
    "NUMERIC_TLD": "PYDOMAINCAGE_NUMERIC_TLD",
    "MIN_LABELS": "PYDOMAINCAGE_MIN_LABELS",
    "PUNYCODE_INVALID": "PYDOMAINCAGE_PUNYCODE_INVALID",
    "PUNYCODE_OVERFLOW": "PYDOMAINCAGE_PUNYCODE_OVERFLOW",
    "PUNYCODE_NONMINIMAL": "PYDOMAINCAGE_PUNYCODE_NONMINIMAL",
    "PUNYCODE_ASCII": "PYDOMAINCAGE_PUNYCODE_ASCII",
    "INVALID_CODE_POINT": "PYDOMAINCAGE_INVALID_CODE_POINT",
    "MIXED_SCRIPT": "PYDOMAINCAGE_MIXED_SCRIPT",
    "WHOLE_SCRIPT_CONFUSABLE": "PYDOMAINCAGE_WHOLE_SCRIPT_CONFUSABLE",
    "VISUALLY_LATIN": "PYDOMAINCAGE_VISUALLY_LATIN",
    "CONFUSABLE": "PYDOMAINCAGE_CONFUSABLE",
    "TYPOSQUAT": "PYDOMAINCAGE_TYPOSQUAT",
    "BRAND_IMPERSONATION": "PYDOMAINCAGE_BRAND_IMPERSONATION",
    "SPECIAL_USE": "PYDOMAINCAGE_SPECIAL_USE",
    "METADATA_HOST": "PYDOMAINCAGE_METADATA_HOST",
    "IP_LITERAL": "PYDOMAINCAGE_IP_LITERAL",
    "INVALID_IP_LITERAL": "PYDOMAINCAGE_INVALID_IP_LITERAL",
    "USERINFO": "PYDOMAINCAGE_USERINFO",
    "URL_SMUGGLING": "PYDOMAINCAGE_URL_SMUGGLING",
    "PERCENT_ENCODED": "PYDOMAINCAGE_PERCENT_ENCODED",
    "PORT_INVALID": "PYDOMAINCAGE_PORT_INVALID",
    "DUPLICATE_HOST": "PYDOMAINCAGE_DUPLICATE_HOST",
    "CONFLICTING_HOST": "PYDOMAINCAGE_CONFLICTING_HOST",
    "HOST_NOT_ALLOWED": "PYDOMAINCAGE_HOST_NOT_ALLOWED",
    "WILDCARD_INVALID": "PYDOMAINCAGE_WILDCARD_INVALID",
    "PUBLIC_SUFFIX_WILDCARD": "PYDOMAINCAGE_PUBLIC_SUFFIX_WILDCARD",
    "ALLOWLIST_INVALID": "PYDOMAINCAGE_ALLOWLIST_INVALID",
    "RESOURCE_LIMIT": "PYDOMAINCAGE_RESOURCE_LIMIT",
}

ERROR_CODES = PYDOMAINCAGE_ERROR_CODES
CODE = MappingProxyType(dict(PYDOMAINCAGE_ERROR_CODES))


class DomainCageError(ValueError):
    """A typed pydomaincage input, policy, validation, or resource failure."""

    def __init__(self, code: str, detail: str, offset: Optional[int] = None, details: Optional[Mapping[str, Any]] = None) -> None:
        if type(code) is not str or not code:
            raise TypeError("error code must be a non-empty string")
        if type(detail) is not str or not detail:
            raise TypeError("error detail must be a non-empty string")
        if offset is not None and (type(offset) is not int or offset < 0):
            raise TypeError("error offset must be a non-negative integer or None")
        self.code = code
        self.detail = detail
        self.offset = offset
        self.details = MappingProxyType(dict(details or {}))
        message = code + ": " + detail
        if offset is not None:
            message += " at offset " + str(offset)
        super().__init__(message)

    def to_finding_fields(self) -> Dict[str, Any]:
        return {
            "code": self.code,
            "message": self.detail,
            "severity": "error",
            "offset": self.offset,
            "details": dict(self.details),
        }

    def __repr__(self) -> str:
        return "DomainCageError({!r}, {!r}, offset={!r})".format(self.code, self.detail, self.offset)
