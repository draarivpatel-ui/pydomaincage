"""Strict hostname, IDNA, homograph, special-use, and policy validation engine."""
from __future__ import annotations

import unicodedata
from typing import Any, Dict, List, Optional, Tuple

from ._input import coerce_text
from .errors import ERROR_CODES as ERROR
from .errors import DomainCageError
from .ip_literals import detect_ip_literal
from .model import DomainParseResult, Finding
from .policy import STRICT_POLICY, DomainPolicy, resolve_policy
from .punycode import punycode_decode, punycode_encode
from .scripts import analyze_label, joiner_findings, validate_bidi_label
from .special_use import classify_special_use
from .suffix import allowlist_pattern_match

DOT_VARIANTS = {
    "\u3002": "ideographic full stop",
    "\uFF0E": "fullwidth full stop",
    "\uFF61": "halfwidth ideographic full stop",
}

_BIDI_FORMATS = frozenset({
    0x061C, 0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
    0x2066, 0x2067, 0x2068, 0x2069,
})

_URL_SMUGGLING = frozenset("/\\?#")
_ACE_PREFIX = "xn--"


def _error(code: str, detail: str, offset: Optional[int] = None, **details: Any) -> DomainCageError:
    return DomainCageError(code, detail, offset, details or None)


def _finding_from_error(error: DomainCageError) -> Finding:
    fields = error.to_finding_fields()
    return Finding(fields["code"], fields["message"], fields["severity"], fields["offset"], fields["details"])


def _cap_findings(findings: List[Finding], policy: DomainPolicy) -> Tuple[Finding, ...]:
    if len(findings) <= policy.max_findings:
        return tuple(findings)
    capped = list(findings[:max(0, policy.max_findings - 1)])
    capped.append(Finding(
        ERROR["RESOURCE_LIMIT"],
        "finding count exceeded the policy cap",
        "error",
        None,
        {"limit": policy.max_findings, "actual": len(findings)},
    ))
    return tuple(capped)


def _scan_hostile_characters(text: str, policy: DomainPolicy) -> None:
    for index, character in enumerate(text):
        codepoint = ord(character)
        category = unicodedata.category(character)
        if codepoint < 0x20 or codepoint == 0x7F or 0x80 <= codepoint <= 0x9F or category == "Cc":
            raise _error(ERROR["CONTROL_CHARACTER"], "hostname contains a control character", index, character="U+%04X" % codepoint)
        if character.isspace() or category in ("Zs", "Zl", "Zp"):
            raise _error(ERROR["WHITESPACE"], "hostname contains whitespace", index, character="U+%04X" % codepoint)
        if codepoint in _BIDI_FORMATS:
            raise _error(ERROR["BIDI_CHARACTER"], "hostname contains a bidirectional format character", index, character="U+%04X" % codepoint)
        if codepoint in (0x200C, 0x200D):
            if not policy.allow_contextual_joiners:
                raise _error(ERROR["INVISIBLE_JOINER"], "hostname contains an invisible joiner", index, character="U+%04X" % codepoint)
            continue
        if category == "Cf" or codepoint in (0xFEFF, 0x2028, 0x2029):
            raise _error(ERROR["INVISIBLE_CHARACTER"], "hostname contains an invisible format character", index, character="U+%04X" % codepoint)
        if category in ("Cs", "Co", "Cn"):
            raise _error(ERROR["INVALID_UNICODE"], "hostname contains a noncharacter, private use, or surrogate value", index, character="U+%04X" % codepoint)
        if codepoint > 0x7F:
            if policy.require_ascii_input:
                raise _error(ERROR["INVALID_CHARACTER"], "policy requires ASCII input", index, character="U+%04X" % codepoint)
            if not policy.allow_unicode_input:
                raise _error(ERROR["INVALID_CHARACTER"], "policy forbids Unicode input", index, character="U+%04X" % codepoint)


def _scan_smuggling(text: str) -> None:
    for index, character in enumerate(text):
        if character == "%":
            raise _error(ERROR["PERCENT_ENCODED"], "hostname contains percent encoding", index)
        if character == "@":
            raise _error(ERROR["USERINFO"], "hostname contains userinfo material", index)
        if character in _URL_SMUGGLING:
            raise _error(ERROR["URL_SMUGGLING"], "hostname contains URL path, query, fragment, or separator material", index)
        if character in ":[]":
            raise _error(ERROR["INVALID_CHARACTER"], "hostname contains port, colon, or bracket material", index)


def _normalize_label_text(label: str, offset: int) -> str:
    lowered = label.lower()
    normalized = unicodedata.normalize("NFC", lowered)
    if not normalized:
        raise _error(ERROR["EMPTY_LABEL"], "domain contains an empty label", offset)
    compatibility = unicodedata.normalize("NFKC", normalized)
    if compatibility != normalized:
        raise _error(ERROR["INVALID_CHARACTER"], "label contains a compatibility character that strict IDNA processing rejects", offset)
    return normalized


def _validate_hyphens(label: str, offset: int, ace: bool = False) -> None:
    if label.startswith("-") or label.endswith("-"):
        raise _error(ERROR["HYPHEN_POSITION"], "label starts or ends with a hyphen", offset)
    if len(label) >= 4 and label[2:4] == "--" and not (ace and label.startswith(_ACE_PREFIX)):
        raise _error(ERROR["HYPHEN_POSITION"], "label has hyphens in the third and fourth positions", offset + 2)


def _validate_label_characters(label: str, policy: DomainPolicy, offset: int) -> None:
    previous_category = ""
    for index, character in enumerate(label):
        codepoint = ord(character)
        category = unicodedata.category(character)
        if character == "-" or "a" <= character <= "z" or "0" <= character <= "9":
            previous_category = category
            continue
        if character == "_" and policy.allow_underscore:
            previous_category = category
            continue
        if codepoint < 0x80:
            raise _error(ERROR["INVALID_CHARACTER"], "label contains a character outside the LDH hostname set", offset + index, character=repr(character))
        if codepoint in (0x200C, 0x200D):
            if not policy.allow_contextual_joiners:
                raise _error(ERROR["INVISIBLE_JOINER"], "label contains an invisible joiner", offset + index)
            previous_category = category
            continue
        if category[0] == "M" and (index == 0 or previous_category[0] not in ("L", "M")):
            raise _error(ERROR["INVALID_CHARACTER"], "combining mark does not follow a letter or another combining mark", offset + index, character="U+%04X" % codepoint, category=category)
        if category[0] in ("L", "M") or category == "Nd":
            previous_category = category
            continue
        raise _error(ERROR["INVALID_CHARACTER"], "label contains a Unicode category forbidden by strict IDNA validation", offset + index, character="U+%04X" % codepoint, category=category)


def _validate_joiners_and_bidi(label: str, offset: int) -> None:
    joiner_errors = joiner_findings(label)
    if joiner_errors:
        first = joiner_errors[0]
        raise _error(first.code, first.message, offset + (first.offset or 0), **dict(first.details))
    if not validate_bidi_label(label):
        raise _error(ERROR["BIDI_RULE"], "label violates conservative RFC 5893 bidirectional rules", offset)


def _validate_ascii_ldh(label: str, policy: DomainPolicy, offset: int) -> None:
    for index, character in enumerate(label):
        if character == "-" or "a" <= character <= "z" or "0" <= character <= "9":
            continue
        if character == "_" and policy.allow_underscore:
            continue
        raise _error(ERROR["INVALID_CHARACTER"], "ASCII label contains a character outside letters, digits, and hyphens", offset + index, character=repr(character))


def _convert_label(input_label: str, policy: DomainPolicy, offset: int) -> Tuple[str, str]:
    label = _normalize_label_text(input_label, offset)
    _validate_hyphens(label, offset, ace=label.startswith(_ACE_PREFIX))
    if label.startswith(_ACE_PREFIX):
        _validate_ascii_ldh(label, policy, offset)
        payload = label[len(_ACE_PREFIX):]
        if not payload:
            raise _error(ERROR["PUNYCODE_INVALID"], "ACE label has an empty punycode payload", offset)
        decoded = punycode_decode(payload, max_bytes=policy.max_input_bytes, max_length=policy.max_label_octets, strict=True)
        if all(ord(character) < 0x80 for character in decoded):
            raise _error(ERROR["PUNYCODE_ASCII"], "ACE label decodes to ASCII and is not a valid IDNA A-label", offset)
        unicode_label = _normalize_label_text(decoded, offset)
        if unicode_label != decoded:
            raise _error(ERROR["PUNYCODE_NONMINIMAL"], "ACE label does not decode to the canonical normalized lowercase IDNA form", offset)
        canonical_payload = punycode_encode(unicode_label, max_bytes=policy.max_input_bytes, max_code_points=policy.max_label_octets * 4)
        if canonical_payload.lower() != payload.lower():
            raise _error(ERROR["PUNYCODE_NONMINIMAL"], "ACE label is not the canonical minimal punycode encoding", offset)
        if unicode_label.startswith(_ACE_PREFIX):
            raise _error(ERROR["PUNYCODE_INVALID"], "ACE label decodes to another ACE prefix", offset)
        _validate_hyphens(unicode_label, offset)
        _validate_label_characters(unicode_label, policy, offset)
        _validate_joiners_and_bidi(unicode_label, offset)
        ascii_label = _ACE_PREFIX + canonical_payload.lower()
    else:
        unicode_label = label
        _validate_label_characters(unicode_label, policy, offset)
        _validate_joiners_and_bidi(unicode_label, offset)
        if all(ord(character) < 0x80 for character in unicode_label):
            _validate_ascii_ldh(unicode_label, policy, offset)
            ascii_label = unicode_label
        else:
            payload = punycode_encode(unicode_label, max_bytes=policy.max_input_bytes, max_code_points=policy.max_label_octets * 4)
            ascii_label = _ACE_PREFIX + payload.lower()
    label_octets = len(ascii_label.encode("ascii"))
    if label_octets < 1 or label_octets > policy.max_label_octets:
        raise _error(ERROR["LABEL_TOO_LONG"], "label exceeds the RFC octet length budget", offset, limit=policy.max_label_octets, actual=label_octets)
    return ascii_label, unicode_label


def _parse_validated(original: str, policy: DomainPolicy) -> Dict[str, Any]:
    if original == "":
        raise _error(ERROR["EMPTY_DOMAIN"], "hostname must not be empty", 0)
    _scan_hostile_characters(original, policy)

    ip_info = detect_ip_literal(original)
    if ip_info.invalid:
        single_colon_port_form = original.count(":") == 1 and not original.startswith("[") and not original.endswith("]")
        if not single_colon_port_form:
            raise _error(ERROR["INVALID_IP_LITERAL"], "input is an invalid IP literal rather than a DNS hostname", 0)
    if ip_info.is_ip_literal:
        if policy.require_dns_hostname or policy.block_ip_literals:
            raise _error(ERROR["IP_LITERAL"], "IP literals are forbidden where a DNS hostname is required", 0, canonical=ip_info.canonical, version=ip_info.version)
        return {
            "ascii": ip_info.canonical,
            "unicode": ip_info.canonical,
            "labels": (),
            "unicode_labels": (),
            "trailing_dot": False,
            "ip_literal": True,
            "ip_canonical": ip_info.canonical,
            "warnings": [],
        }

    _scan_smuggling(original)
    warnings = []
    text = original
    for variant, name in DOT_VARIANTS.items():
        position = text.find(variant)
        if position >= 0:
            if not policy.allow_unicode_dot_normalization:
                raise _error(ERROR["DOT_VARIANT"], "hostname contains a Unicode dot variant", position, variant=name)
            text = text.replace(variant, ".")
            warnings.append(Finding(ERROR["DOT_VARIANT"], "Unicode dot variant was normalized to an ASCII dot", "warning", position, {"variant": name}))

    trailing_dot = False
    if text.endswith("."):
        if not policy.allow_trailing_dot:
            raise _error(ERROR["TRAILING_DOT"], "trailing root dot creates a distinct hostname form", len(text) - 1)
        trailing_dot = True
        text = text[:-1]
        warnings.append(Finding(ERROR["TRAILING_DOT"], "trailing root dot was removed by policy", "warning", len(original) - 1, {}))
    if not text:
        raise _error(ERROR["EMPTY_DOMAIN"], "hostname must not be empty", 0)
    if text.startswith("."):
        raise _error(ERROR["EMPTY_LABEL"], "hostname starts with an empty label", 0)

    raw_labels = text.split(".")
    if len(raw_labels) > policy.max_labels:
        raise _error(ERROR["TOO_MANY_LABELS"], "hostname exceeds the label count cap", 0, limit=policy.max_labels, actual=len(raw_labels))
    ascii_labels = []
    unicode_labels = []
    offset = 0
    for raw_label in raw_labels:
        if raw_label == "":
            raise _error(ERROR["EMPTY_LABEL"], "hostname contains consecutive dots or an empty label", offset)
        ascii_label, unicode_label = _convert_label(raw_label, policy, offset)
        ascii_labels.append(ascii_label)
        unicode_labels.append(unicode_label)
        offset += len(raw_label) + 1

    ascii_domain = ".".join(ascii_labels)
    wire_length = len(ascii_domain.encode("ascii"))
    if wire_length > policy.max_name_octets:
        raise _error(ERROR["DOMAIN_TOO_LONG"], "hostname exceeds the total wire length budget", 0, limit=policy.max_name_octets, actual=wire_length)
    if len(ascii_labels) < policy.min_labels:
        raise _error(ERROR["MIN_LABELS"], "hostname does not contain enough labels for this policy", 0, minimum=policy.min_labels, actual=len(ascii_labels))
    if ascii_labels and ascii_labels[-1].isdigit() and not policy.allow_numeric_tld:
        raise _error(ERROR["NUMERIC_TLD"], "all-numeric final labels are forbidden because they enable IP confusion", len(ascii_domain) - len(ascii_labels[-1]))
    return {
        "ascii": ascii_domain,
        "unicode": ".".join(unicode_labels),
        "labels": tuple(ascii_labels),
        "unicode_labels": tuple(unicode_labels),
        "trailing_dot": trailing_dot,
        "ip_literal": False,
        "ip_canonical": None,
        "warnings": warnings,
    }


def _allowlist_pattern_policy() -> DomainPolicy:
    return STRICT_POLICY.replace(
        block_ip_literals=False,
        require_dns_hostname=False,
        allow_numeric_tld=True,
        min_labels=1,
        allow_unicode_dot_normalization=False,
        allow_trailing_dot=False,
        block_mixed_script=False,
        block_whole_script_confusable=False,
        block_joiner_abuse=False,
    )


def _normalize_allowlist_pattern(pattern: str) -> str:
    if type(pattern) is not str or not pattern:
        raise _error(ERROR["ALLOWLIST_INVALID"], "allowlist entries must be non-empty strings")
    if "*" in pattern and not (pattern.startswith("*.") and pattern.count("*") == 1):
        raise _error(ERROR["ALLOWLIST_INVALID"], "allowlist wildcards must be a single leftmost star label")
    if pattern.startswith("*."):
        from .wildcard import validate_tls_wildcard_pattern

        try:
            return validate_tls_wildcard_pattern(pattern)
        except DomainCageError as error:
            raise _error(ERROR["ALLOWLIST_INVALID"], "allowlist wildcard is not a valid TLS wildcard pattern", 0, entry=pattern, cause=error.code)
    if pattern.startswith("."):
        suffix_text = pattern[1:]
        prefix = "."
    else:
        suffix_text = pattern
        prefix = ""
    if not suffix_text or "*" in suffix_text:
        raise _error(ERROR["ALLOWLIST_INVALID"], "allowlist entry has an invalid suffix")
    try:
        parsed = _parse_validated(suffix_text, _allowlist_pattern_policy())
    except DomainCageError as error:
        raise _error(ERROR["ALLOWLIST_INVALID"], "allowlist entry is not a valid hostname pattern", 0, entry=pattern, cause=error.code)
    return prefix + parsed["ascii"]


def _allowlist_match_or_raise(ascii_host: str, patterns: Tuple[str, ...]) -> bool:
    for pattern in patterns:
        normalized_pattern = _normalize_allowlist_pattern(pattern)
        if allowlist_pattern_match(ascii_host, normalized_pattern):
            return True
    return False


def parse_domain(value: Any, policy: Any = None) -> DomainParseResult:
    """Parse and audit one hostname without raising for ordinary validation failures."""

    resolved = resolve_policy(policy)
    original = coerce_text(value, resolved.max_input_bytes, "hostname")
    findings: List[Finding] = []
    try:
        parsed = _parse_validated(original, resolved)
    except DomainCageError as error:
        findings.append(_finding_from_error(error))
        return DomainParseResult(original, None, None, (), (), False, _cap_findings(findings, resolved))

    findings.extend(parsed["warnings"])
    ascii_domain = parsed["ascii"]
    unicode_domain = parsed["unicode"]
    special_kind = None
    metadata = False

    if not parsed["ip_literal"]:
        classification = classify_special_use(ascii_domain)
        if classification is not None:
            special_kind = classification["kind"]
            metadata = bool(classification["metadata"])
            if metadata and resolved.block_metadata:
                findings.append(Finding(ERROR["METADATA_HOST"], "hostname targets a cloud metadata or instance-data name", "error", None, {"matched": classification["matched"], "kind": classification["kind"]}))
            elif resolved.block_special_use:
                findings.append(Finding(ERROR["SPECIAL_USE"], "hostname is inside an internal, reserved, reverse DNS, or special-use namespace", "error", None, {"matched": classification["matched"], "kind": classification["kind"]}))

        for index, unicode_label in enumerate(parsed["unicode_labels"]):
            analysis = analyze_label(unicode_label)
            label_offset = len(".".join(parsed["unicode_labels"][:index])) + (1 if index else 0)
            if analysis.mixed_script and resolved.block_mixed_script:
                findings.append(Finding(ERROR["MIXED_SCRIPT"], "label mixes characters from multiple scripts", "error", label_offset, {"label": unicode_label, "scripts": list(analysis.scripts)}))
            if analysis.whole_script_latin_confusable and resolved.block_whole_script_confusable:
                findings.append(Finding(ERROR["WHOLE_SCRIPT_CONFUSABLE"], "non-Latin label is wholly confusable with Latin text", "error", label_offset, {"label": unicode_label, "skeleton": analysis.skeleton}))
            elif analysis.visually_latin and resolved.block_whole_script_confusable:
                findings.append(Finding(ERROR["VISUALLY_LATIN"], "label contains non-ASCII characters that visually fold into Latin text", "error", label_offset, {"label": unicode_label, "skeleton": analysis.skeleton}))
            if analysis.joiner_findings and resolved.block_joiner_abuse:
                first = analysis.joiner_findings[0]
                findings.append(Finding(first.code, first.message, "error", label_offset + (first.offset or 0), dict(first.details)))

        if resolved.enforce_allowlist:
            try:
                allowed = _allowlist_match_or_raise(ascii_domain, resolved.allowlist)
            except DomainCageError as error:
                findings.append(_finding_from_error(error))
                allowed = False
            if not allowed and not any(item.code == ERROR["ALLOWLIST_INVALID"] for item in findings):
                findings.append(Finding(ERROR["HOST_NOT_ALLOWED"], "hostname is not allowed by the policy allowlist", "error", None, {"hostname": ascii_domain}))

        if resolved.protected_domains:
            from .threat import assess_threat

            assessment = assess_threat(ascii_domain, resolved.protected_domains, max_edit_distance=resolved.max_edit_distance)
            if assessment.suspicious and resolved.block_confusables:
                for match in assessment.matches:
                    if match.kind == "confusable":
                        code = ERROR["CONFUSABLE"]
                    elif match.kind == "typosquat":
                        code = ERROR["TYPOSQUAT"]
                    else:
                        code = ERROR["BRAND_IMPERSONATION"]
                    findings.append(Finding(code, match.detail, "error", None, match.to_dict()))

    capped = _cap_findings(findings, resolved)
    ok = not any(item.severity == "error" for item in capped)
    return DomainParseResult(
        original=original,
        ascii=ascii_domain,
        unicode=unicode_domain,
        labels=parsed["labels"],
        unicode_labels=parsed["unicode_labels"],
        ok=ok,
        findings=capped,
        trailing_dot=parsed["trailing_dot"],
        ip_literal=parsed["ip_literal"],
        ip_canonical=parsed["ip_canonical"],
        special_use=special_kind,
        metadata=metadata,
    )


def normalize_domain(value: Any, policy: Any = None) -> str:
    """Return the canonical lowercase ASCII hostname or raise the first error."""

    result = parse_domain(value, policy)
    result.raise_if_invalid()
    if result.ascii is None:
        raise DomainCageError(ERROR["INVALID_INPUT"], "hostname did not produce a canonical ASCII form")
    return result.ascii


def to_ascii(value: Any, policy: Any = None) -> str:
    """Alias for strict canonical ASCII normalization."""

    return normalize_domain(value, policy)


def to_unicode(value: Any, policy: Any = None) -> str:
    """Return the canonical Unicode presentation form of a valid hostname."""

    result = parse_domain(value, policy)
    result.raise_if_invalid()
    if result.unicode is None:
        raise DomainCageError(ERROR["INVALID_INPUT"], "hostname did not produce a Unicode form")
    return result.unicode


def validate_sni_hostname(value: Any, policy: Any = None) -> str:
    """Validate a TLS SNI host_name and return its canonical ASCII form.

    RFC 6066 host_name is a DNS hostname, not an IP literal. The SNI preset
    is used unless a stricter custom immutable policy is supplied.
    """

    resolved = resolve_policy(policy) if policy is not None else resolve_policy("sni")
    resolved = resolved.replace(require_dns_hostname=True, block_ip_literals=True, allow_trailing_dot=False)
    return normalize_domain(value, resolved)
