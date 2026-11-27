"""Strict IPv4 and IPv6 literal recognition, including shorthand IPv4 forms."""
from __future__ import annotations

import ipaddress
from typing import Optional, Tuple

from .model import IpLiteralInfo

_DECIMAL_DIGITS = frozenset("0123456789")
_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")


def _parse_ipv4_number(piece: str) -> Optional[Tuple[int, str, bool]]:
    if not piece or len(piece) > 12:
        return None
    base = 10
    body = piece
    form = "decimal"
    decimal_leading_zero = False
    if piece.startswith(("0x", "0X")):
        base = 16
        body = piece[2:]
        form = "hexadecimal"
        if not body or any(character not in _HEX_DIGITS for character in body):
            return None
    elif len(piece) > 1 and piece.startswith("0"):
        base = 8
        body = piece[1:]
        form = "octal"
        if not body or any(character < "0" or character > "7" for character in body):
            return None
    elif any(character not in _DECIMAL_DIGITS for character in piece):
        return None
    value = 0
    for character in body:
        digit = int(character, base)
        value = value * base + digit
        if value > 0xFFFFFFFF:
            return None
    if form == "decimal" and len(piece) > 1 and piece.startswith("0"):
        decimal_leading_zero = True
    return value, form, decimal_leading_zero


def _ipv4_text(value: int) -> str:
    return ".".join(str((value >> shift) & 0xFF) for shift in (24, 16, 8, 0))


def parse_ipv4_literal(input_value: str) -> Optional[dict]:
    if type(input_value) is not str or not input_value or len(input_value) > 64 or "%" in input_value:
        return None
    pieces = input_value.split(".")
    if len(pieces) < 1 or len(pieces) > 4 or any(not piece for piece in pieces):
        return None
    parsed = []
    for piece in pieces:
        number = _parse_ipv4_number(piece)
        if number is None:
            return None
        parsed.append(number)
    values = [entry[0] for entry in parsed]
    address = None
    shape = "integer"
    if len(values) == 1 and values[0] <= 0xFFFFFFFF:
        address = values[0]
        shape = "integer"
    elif len(values) == 2 and values[0] <= 0xFF and values[1] <= 0xFFFFFF:
        address = (values[0] << 24) | values[1]
        shape = "shorthand"
    elif len(values) == 3 and values[0] <= 0xFF and values[1] <= 0xFF and values[2] <= 0xFFFF:
        address = (values[0] << 24) | (values[1] << 16) | values[2]
        shape = "shorthand"
    elif len(values) == 4 and all(value <= 0xFF for value in values):
        address = (values[0] << 24) | (values[1] << 16) | (values[2] << 8) | values[3]
        shape = "dotted"
    if address is None:
        return None
    forms = sorted(set(entry[1] for entry in parsed) | ({shape} if shape != "dotted" else set()))
    strict_dotted = len(pieces) == 4 and all(piece.isdigit() and (piece == "0" or not piece.startswith("0")) for piece in pieces)
    ambiguous = not strict_dotted or any(entry[1] != "decimal" or entry[2] for entry in parsed)
    return {
        "version": 4,
        "canonical": _ipv4_text(address),
        "integer": address,
        "pieces": tuple(values),
        "forms": tuple(forms),
        "strict_dotted": strict_dotted,
        "ambiguous": ambiguous,
    }


def parse_ipv6_literal(input_value: str) -> Optional[dict]:
    if type(input_value) is not str or not input_value or len(input_value) > 128 or "%" in input_value:
        return None
    text = input_value
    if text.startswith("[") or text.endswith("]"):
        if not text.startswith("[") or not text.endswith("]") or len(text) < 3:
            return None
        text = text[1:-1]
    if "[" in text or "]" in text:
        return None
    try:
        address = ipaddress.IPv6Address(text)
    except (ipaddress.AddressValueError, ValueError):
        return None
    mapped = address.ipv4_mapped
    canonical = "::ffff:" + str(mapped) if mapped is not None else address.compressed
    return {"version": 6, "canonical": canonical, "integer": int(address), "forms": ("ipv4-mapped",) if mapped is not None else ()}


def detect_ip_literal(input_value: str) -> IpLiteralInfo:
    """Classify bracketed or raw IP literal text without accepting lookalikes."""

    if type(input_value) is not str or not input_value:
        return IpLiteralInfo(False, 0, None, False, False, False, ())
    text = input_value
    bracketed = False
    if text.startswith("[") or text.endswith("]"):
        bracketed = True
        if not text.startswith("[") or not text.endswith("]"):
            return IpLiteralInfo(False, 0, None, bracketed, False, True, ())
        text = text[1:-1]
    if ":" in text:
        ipv6 = parse_ipv6_literal(text)
        return IpLiteralInfo(
            ipv6 is not None,
            6 if ipv6 is not None else 0,
            ipv6["canonical"] if ipv6 is not None else None,
            bracketed,
            False,
            ipv6 is None,
            ipv6["forms"] if ipv6 is not None else (),
        )
    if bracketed:
        return IpLiteralInfo(False, 0, None, bracketed, False, True, ())
    ipv4 = parse_ipv4_literal(text)
    if ipv4 is not None:
        return IpLiteralInfo(True, 4, ipv4["canonical"], bracketed, ipv4["ambiguous"], False, ipv4["forms"])
    numericish = bool(text) and len(text) <= 64 and all(character in "0123456789abcdefABCDEFxX." for character in text) and any(character.isdigit() for character in text)
    hex_prefixed = len(text) <= 64 and text.lower().startswith("0x")
    if hex_prefixed or (numericish and ("." in text or text.startswith(("0x", "0X")) or text.isdigit())):
        return IpLiteralInfo(False, 0, None, bracketed, True, True, ())
    return IpLiteralInfo(False, 0, None, bracketed, False, False, ())
