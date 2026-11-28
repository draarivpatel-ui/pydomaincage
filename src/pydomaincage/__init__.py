"""Zero-dependency hostname, IDNA, homograph, wildcard, SNI, and Host header firewall."""
from __future__ import annotations

from ._public_suffix import PUBLIC_SUFFIX_SNAPSHOT_COMMIT, PUBLIC_SUFFIX_SNAPSHOT_SOURCE, PUBLIC_SUFFIX_SNAPSHOT_VERSION
from .domain import normalize_domain, parse_domain, to_ascii, to_unicode, validate_sni_hostname
from .errors import ERROR_CODES, PYDOMAINCAGE_ERROR_CODES, DomainCageError
from .host_header import audit_host_header
from .ip_literals import detect_ip_literal, parse_ipv4_literal, parse_ipv6_literal
from .model import DomainParseResult, Finding, HostHeaderResult, IpLiteralInfo, LabelAnalysis, ThreatAssessment, ThreatMatch
from .policy import DOMAIN_POLICY_FIELDS, EMAIL_DOMAIN_POLICY, HOST_HEADER_POLICY, POLICY_PRESET_NAMES, SNI_POLICY, STRICT_POLICY, TENANT_POLICY, DomainPolicy, get_policy, resolve_policy
from .punycode import punycode_decode, punycode_encode
from .scripts import analyze_label, confusable_skeleton, script_for_codepoint, script_of_char, scripts_for_label
from .special_use import SPECIAL_USE_EXACT_NAMES, SPECIAL_USE_SUFFIXES, classify_special_use, is_internal_domain, is_metadata_hostname, is_special_use_domain
from .terminal import terminal_safe
from .threat import assess_threat, damerau_levenshtein, is_confusable_with
from .wildcard import match_tls_wildcard, matches_allowlist, validate_tls_wildcard_pattern

PYDOMAINCAGE_VERSION = "1.0.0"
__version__ = PYDOMAINCAGE_VERSION

__all__ = (
    "PYDOMAINCAGE_VERSION",
    "PUBLIC_SUFFIX_SNAPSHOT_VERSION",
    "PUBLIC_SUFFIX_SNAPSHOT_COMMIT",
    "PUBLIC_SUFFIX_SNAPSHOT_SOURCE",
    "PYDOMAINCAGE_ERROR_CODES",
    "ERROR_CODES",
    "DomainCageError",
    "DomainPolicy",
    "DOMAIN_POLICY_FIELDS",
    "STRICT_POLICY",
    "SNI_POLICY",
    "TENANT_POLICY",
    "HOST_HEADER_POLICY",
    "EMAIL_DOMAIN_POLICY",
    "POLICY_PRESET_NAMES",
    "get_policy",
    "resolve_policy",
    "Finding",
    "LabelAnalysis",
    "DomainParseResult",
    "HostHeaderResult",
    "ThreatMatch",
    "ThreatAssessment",
    "IpLiteralInfo",
    "parse_domain",
    "normalize_domain",
    "to_ascii",
    "to_unicode",
    "validate_sni_hostname",
    "audit_host_header",
    "punycode_encode",
    "punycode_decode",
    "analyze_label",
    "script_for_codepoint",
    "script_of_char",
    "scripts_for_label",
    "confusable_skeleton",
    "assess_threat",
    "is_confusable_with",
    "damerau_levenshtein",
    "classify_special_use",
    "is_special_use_domain",
    "is_internal_domain",
    "is_metadata_hostname",
    "SPECIAL_USE_SUFFIXES",
    "SPECIAL_USE_EXACT_NAMES",
    "detect_ip_literal",
    "parse_ipv4_literal",
    "parse_ipv6_literal",
    "match_tls_wildcard",
    "validate_tls_wildcard_pattern",
    "matches_allowlist",
    "terminal_safe",
)
