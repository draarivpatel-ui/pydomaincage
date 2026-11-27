"""Validated immutable policy objects and named security presets."""
from __future__ import annotations

import dataclasses
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Optional, Tuple

from ._immutable import harden_frozen_dataclass
from ._input import collect_bounded
from .errors import ERROR_CODES as ERROR
from .errors import DomainCageError

_BOOLEAN_FIELDS = (
    "allow_unicode_input",
    "allow_unicode_dot_normalization",
    "allow_trailing_dot",
    "allow_contextual_joiners",
    "block_mixed_script",
    "block_whole_script_confusable",
    "block_joiner_abuse",
    "block_ip_literals",
    "block_special_use",
    "block_metadata",
    "block_confusables",
    "require_dns_hostname",
    "allow_underscore",
    "require_ascii_input",
    "allow_numeric_tld",
    "enforce_allowlist",
)

_INTEGER_FIELDS = (
    "max_input_bytes",
    "max_labels",
    "max_label_octets",
    "max_name_octets",
    "max_protected_domains",
    "max_edit_distance",
    "max_findings",
    "min_labels",
)


def _invalid_policy(message: str, field_name: Optional[str] = None) -> DomainCageError:
    return DomainCageError(ERROR["INVALID_POLICY"], message, details={"field": field_name})


def _validate_bool(name: str, value: Any) -> bool:
    if type(value) is not bool:
        raise _invalid_policy(name + " must be a boolean", name)
    return value


def _validate_int(name: str, value: Any, minimum: int = 1, maximum: int = 1000000) -> int:
    if type(value) is not int or value < minimum or value > maximum:
        raise _invalid_policy(name + " must be an integer within the supported range", name)
    return value


def _copy_names(value: Iterable[str], name: str, max_entries: int, max_bytes: int) -> Tuple[str, ...]:
    if isinstance(value, str):
        raw_items = (value,)
    else:
        try:
            iterator = iter(value)
        except TypeError:
            raise _invalid_policy(name + " must be an iterable of strings", name)
        raw_items, exceeded = collect_bounded(iterator, max_entries)
        if exceeded:
            raise _invalid_policy(name + " exceeds the entry cap", name)
    if len(raw_items) > max_entries:
        raise _invalid_policy(name + " exceeds the entry cap", name)
    output = []
    seen = set()
    for item in raw_items:
        if type(item) is not str:
            raise _invalid_policy(name + " entries must be strings", name)
        try:
            byte_length = len(item.encode("utf-8"))
        except UnicodeEncodeError:
            raise _invalid_policy(name + " entries must be valid Unicode", name)
        if not item or byte_length > max_bytes:
            raise _invalid_policy(name + " entries have invalid lengths", name)
        if any(ord(character) < 0x21 or ord(character) == 0x7F for character in item):
            raise _invalid_policy(name + " entries must not contain whitespace or controls", name)
        lowered = item.lower()
        if lowered not in seen:
            seen.add(lowered)
            output.append(item)
    return tuple(output)


@harden_frozen_dataclass
@dataclass(frozen=True)
class DomainPolicy:
    """Immutable hostname validation and enforcement policy."""

    max_input_bytes: int = 1024
    max_labels: int = 127
    max_label_octets: int = 63
    max_name_octets: int = 253
    max_protected_domains: int = 256
    max_edit_distance: int = 2
    max_findings: int = 256
    min_labels: int = 1
    allow_unicode_input: bool = True
    allow_unicode_dot_normalization: bool = False
    allow_trailing_dot: bool = False
    allow_contextual_joiners: bool = False
    block_mixed_script: bool = True
    block_whole_script_confusable: bool = True
    block_joiner_abuse: bool = True
    block_ip_literals: bool = True
    block_special_use: bool = True
    block_metadata: bool = True
    block_confusables: bool = True
    require_dns_hostname: bool = True
    allow_underscore: bool = False
    require_ascii_input: bool = False
    allow_numeric_tld: bool = False
    enforce_allowlist: bool = False
    protected_domains: Tuple[str, ...] = field(default_factory=tuple)
    allowlist: Tuple[str, ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        for name in _BOOLEAN_FIELDS:
            _validate_bool(name, getattr(self, name))
        for name in _INTEGER_FIELDS:
            minimum = 0 if name == "max_findings" else 1
            _validate_int(name, getattr(self, name), minimum=minimum)
        if self.max_edit_distance > 10:
            raise _invalid_policy("max_edit_distance cannot exceed the threat assessor bound", "max_edit_distance")
        if self.max_label_octets > 63:
            raise _invalid_policy("max_label_octets cannot exceed the RFC label length", "max_label_octets")
        if self.max_name_octets > 253:
            raise _invalid_policy("max_name_octets cannot exceed the strict hostname budget", "max_name_octets")
        if self.max_labels > 127:
            raise _invalid_policy("max_labels cannot exceed 127", "max_labels")
        if self.min_labels > self.max_labels:
            raise _invalid_policy("min_labels cannot exceed max_labels", "min_labels")
        object.__setattr__(self, "protected_domains", _copy_names(self.protected_domains, "protected_domains", self.max_protected_domains, self.max_input_bytes))
        object.__setattr__(self, "allowlist", _copy_names(self.allowlist, "allowlist", self.max_protected_domains, self.max_input_bytes))

    def replace(self, **changes: Any) -> "DomainPolicy":
        for key in changes:
            if key not in DOMAIN_POLICY_FIELDS:
                raise _invalid_policy("unknown policy option " + repr(key), key)
        return dataclasses.replace(self, **changes)

    def to_dict(self) -> dict:
        output = {}
        for name in DOMAIN_POLICY_FIELDS:
            value = getattr(self, name)
            if isinstance(value, tuple):
                value = list(value)
            output[name] = value
        return output


DOMAIN_POLICY_FIELDS = frozenset(field.name for field in dataclasses.fields(DomainPolicy))


def _make_policy(**overrides: Any) -> DomainPolicy:
    values = {name: getattr(DomainPolicy(), name) for name in DOMAIN_POLICY_FIELDS}
    values.update(overrides)
    return DomainPolicy(**values)


STRICT_POLICY = _make_policy()
SNI_POLICY = _make_policy(
    allow_trailing_dot=False,
    allow_unicode_dot_normalization=False,
    block_ip_literals=True,
    require_dns_hostname=True,
)
TENANT_POLICY = _make_policy(
    max_input_bytes=2048,
    max_protected_domains=512,
    max_edit_distance=2,
)
HOST_HEADER_POLICY = _make_policy(
    require_ascii_input=True,
    allow_unicode_input=False,
    allow_unicode_dot_normalization=False,
    allow_trailing_dot=False,
)
EMAIL_DOMAIN_POLICY = _make_policy(
    min_labels=2,
    allow_unicode_dot_normalization=False,
    allow_trailing_dot=False,
)

_POLICY_PRESETS = {
    "strict": STRICT_POLICY,
    "sni": SNI_POLICY,
    "tenant": TENANT_POLICY,
    "host-header": HOST_HEADER_POLICY,
    "host_header": HOST_HEADER_POLICY,
    "hostheader": HOST_HEADER_POLICY,
    "email": EMAIL_DOMAIN_POLICY,
    "email-domain": EMAIL_DOMAIN_POLICY,
    "email_domain": EMAIL_DOMAIN_POLICY,
}

POLICY_PRESET_NAMES = tuple(sorted(_POLICY_PRESETS))


def get_policy(name: str) -> DomainPolicy:
    """Return one immutable named policy preset."""

    if type(name) is not str:
        raise DomainCageError(ERROR["INVALID_POLICY"], "policy preset name must be a string")
    key = name.lower()
    if key not in _POLICY_PRESETS:
        raise DomainCageError(ERROR["INVALID_POLICY"], "unknown policy preset", details={"expected": list(POLICY_PRESET_NAMES)})
    return _POLICY_PRESETS[key]


def resolve_policy(policy: Any = None) -> DomainPolicy:
    """Resolve None, a preset name, a DomainPolicy, or a mapping of overrides."""

    if policy is None:
        return STRICT_POLICY
    if isinstance(policy, DomainPolicy):
        return policy
    if type(policy) is str:
        return get_policy(policy)
    if isinstance(policy, Mapping):
        return STRICT_POLICY.replace(**dict(policy))
    raise DomainCageError(ERROR["INVALID_POLICY"], "policy must be a preset name, DomainPolicy, mapping, or None")
