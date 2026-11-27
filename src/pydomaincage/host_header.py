"""HTTP Host header and HTTP/2 authority validation firewall."""
from __future__ import annotations

from typing import Any, Iterable, List, Optional, Tuple

from ._input import coerce_text, collect_bounded
from .domain import parse_domain
from .errors import ERROR_CODES as ERROR
from .errors import DomainCageError
from .model import Finding, HostHeaderResult
from .policy import HOST_HEADER_POLICY, DomainPolicy, resolve_policy
from .wildcard import matches_allowlist


def _header_error(code: str, detail: str, offset: int = 0, **details: Any) -> DomainCageError:
    return DomainCageError(code, detail, offset, details or None)


def _finding(error: DomainCageError) -> Finding:
    fields = error.to_finding_fields()
    return Finding(fields["code"], fields["message"], fields["severity"], fields["offset"], fields["details"])


def _scan_header_text(text: str) -> List[Finding]:
    findings = []
    for index, character in enumerate(text):
        codepoint = ord(character)
        if character in ("\r", "\n"):
            findings.append(Finding(ERROR["CONTROL_CHARACTER"], "Host header contains CR or LF injection material", "error", index, {"character": "CR" if character == "\r" else "LF"}))
        elif character.isspace() or codepoint < 0x20 or 0x7F <= codepoint <= 0x9F:
            findings.append(Finding(ERROR["WHITESPACE"], "Host header contains whitespace or control material", "error", index, {"character": "U+%04X" % codepoint}))
        elif character == "@":
            findings.append(Finding(ERROR["USERINFO"], "Host header contains userinfo material", "error", index, {}))
    return findings


def _parse_port(port_text: Optional[str], offset: int) -> Optional[int]:
    if port_text is None:
        return None
    if port_text == "":
        raise _header_error(ERROR["PORT_INVALID"], "Host header port is empty", offset)
    if any(character < "0" or character > "9" for character in port_text):
        raise _header_error(ERROR["PORT_INVALID"], "Host header port contains non-digit characters", offset)
    if len(port_text) > 5:
        raise _header_error(ERROR["PORT_INVALID"], "Host header port exceeds the integer range", offset)
    if len(port_text) > 1 and port_text.startswith("0"):
        raise _header_error(ERROR["PORT_INVALID"], "Host header port uses ambiguous leading zeros", offset)
    value = int(port_text, 10)
    if value < 1 or value > 65535:
        raise _header_error(ERROR["PORT_INVALID"], "Host header port is outside 1 through 65535", offset, value=value)
    return value


def _split_host_port(text: str) -> Tuple[str, Optional[str], int, bool]:
    if text.startswith("["):
        closing = text.find("]")
        if closing < 0:
            raise _header_error(ERROR["INVALID_IP_LITERAL"], "bracketed IP literal is missing a closing bracket", 0)
        host = text[:closing + 1]
        remainder = text[closing + 1:]
        if remainder == "":
            return host, None, len(text), True
        if not remainder.startswith(":"):
            raise _header_error(ERROR["INVALID_CHARACTER"], "unexpected material follows a bracketed host", closing + 1)
        return host, remainder[1:], closing + 2, True
    colon_count = text.count(":")
    if colon_count == 0:
        return text, None, len(text), False
    if colon_count == 1:
        host, port = text.rsplit(":", 1)
        return host, port, len(host) + 1, False
    return text, None, len(text), False


def _coerce_sequence(value: Any, policy: DomainPolicy) -> Tuple[str, ...]:
    if isinstance(value, (str, bytes, bytearray, memoryview)):
        return (coerce_text(value, policy.max_input_bytes, "Host header"),)
    if isinstance(value, Iterable):
        try:
            iterator = iter(value)
        except TypeError:
            raise _header_error(ERROR["INVALID_INPUT"], "Host header input must be text, bytes, or a bounded sequence")
        raw_items, exceeded = collect_bounded(iterator, 16)
        if exceeded:
            raise _header_error(ERROR["RESOURCE_LIMIT"], "too many Host header values", 0, limit=16, actual="more than 16")
        return tuple(coerce_text(item, policy.max_input_bytes, "Host header") for item in raw_items)
    raise _header_error(ERROR["INVALID_INPUT"], "Host header input must be text, bytes, or a bounded sequence")


def audit_host_header(value: Any, policy: Any = None, allowlist: Any = None) -> HostHeaderResult:
    """Audit HTTP Host or authority syntax, port, duplicates, and allowlists."""

    resolved = resolve_policy(policy) if policy is not None else HOST_HEADER_POLICY
    values = _coerce_sequence(value, resolved)
    if not values:
        error = _header_error(ERROR["EMPTY_DOMAIN"], "Host header must not be empty")
        return HostHeaderResult("", None, None, None, False, (_finding(error),))
    original = values[0] if len(values) == 1 else ",".join(values)
    findings: List[Finding] = []

    if len(values) > 1:
        if all(item == values[0] for item in values[1:]):
            findings.append(Finding(ERROR["DUPLICATE_HOST"], "duplicate Host header values are forbidden", "error", None, {"count": len(values)}))
        else:
            findings.append(Finding(ERROR["CONFLICTING_HOST"], "conflicting Host header values are forbidden", "error", None, {"count": len(values)}))

    text = values[0]
    findings.extend(_scan_header_text(text))
    host = None
    port = None
    normalized_host = None
    try:
        host, port_text, port_offset, bracketed = _split_host_port(text)
        port = _parse_port(port_text, port_offset)
        if host == "":
            raise _header_error(ERROR["EMPTY_DOMAIN"], "Host header host is empty", 0)
        if not bracketed and host.count(":") > 1:
            raise _header_error(ERROR["INVALID_IP_LITERAL"], "IPv6 literals in a Host header must be enclosed in brackets", 0)
        domain_result = parse_domain(host, resolved)
        findings.extend(domain_result.findings)
        if domain_result.ok and domain_result.ascii is not None:
            normalized_host = "[" + domain_result.ascii + "]" if bracketed and domain_result.ip_literal else domain_result.ascii
            effective_allowlist = resolved.allowlist if allowlist is None else allowlist
            if effective_allowlist:
                try:
                    if not matches_allowlist(domain_result.ascii, effective_allowlist, resolved):
                        findings.append(Finding(ERROR["HOST_NOT_ALLOWED"], "Host header is not allowed by the allowlist", "error", None, {"host": domain_result.ascii}))
                except DomainCageError as error:
                    findings.append(_finding(error))
    except DomainCageError as error:
        findings.append(_finding(error))

    deduped = []
    seen = set()
    for item in findings:
        key = (item.code, item.message, item.offset)
        if key not in seen:
            seen.add(key)
            deduped.append(item)
    limited = tuple(deduped[:resolved.max_findings])
    if len(deduped) > len(limited):
        limited = limited + (Finding(ERROR["RESOURCE_LIMIT"], "Host header finding count exceeded the policy cap", "error", None, {"limit": resolved.max_findings, "actual": len(deduped)}),)
    ok = not any(item.severity == "error" for item in limited)
    return HostHeaderResult(original, host, port, normalized_host, ok, limited)
