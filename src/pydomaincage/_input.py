"""Input coercion with byte bounds before copying or decoding."""
from __future__ import annotations

from typing import Any

from .errors import ERROR_CODES as ERROR
from .errors import DomainCageError


def reject_surrogates(text: str) -> None:
    for index, character in enumerate(text):
        codepoint = ord(character)
        if 0xD800 <= codepoint <= 0xDFFF:
            raise DomainCageError(ERROR["UNPAIRED_SURROGATE"], "input contains an unpaired surrogate", index)
        if codepoint > 0x10FFFF:
            raise DomainCageError(ERROR["INVALID_UNICODE"], "input contains a value outside Unicode", index)


def collect_bounded(value: Any, limit: int) -> tuple:
    """Collect at most limit items and report whether the iterable exceeded it."""

    items = []
    for item in value:
        if len(items) >= limit:
            return tuple(items), True
        items.append(item)
    return tuple(items), False


def coerce_text(value: Any, max_bytes: int, what: str = "input") -> str:
    """Return text after enforcing byte bounds before any copy or decode."""

    if type(max_bytes) is not int or max_bytes < 1:
        raise DomainCageError(ERROR["INVALID_POLICY"], "max input byte bound must be positive")
    if type(value) is str:
        try:
            byte_length = len(value.encode("utf-8"))
        except UnicodeEncodeError as error:
            raise DomainCageError(ERROR["UNPAIRED_SURROGATE"], what + " contains an unpaired surrogate", error.start)
        if byte_length > max_bytes:
            raise DomainCageError(ERROR["INPUT_TOO_LARGE"], what + " exceeds the input byte cap", details={"limit": max_bytes, "actual": byte_length})
        reject_surrogates(value)
        return value
    if isinstance(value, (bytes, bytearray, memoryview)):
        if isinstance(value, memoryview):
            if value.itemsize != 1 or value.format not in ("B", "b", "c"):
                raise DomainCageError(ERROR["INVALID_INPUT"], what + " memoryview must use a one-byte element format")
            if not value.c_contiguous:
                raise DomainCageError(ERROR["INVALID_INPUT"], what + " memoryview must be C-contiguous before copying")
            byte_length = value.nbytes
        else:
            byte_length = len(value)
        if byte_length > max_bytes:
            raise DomainCageError(ERROR["INPUT_TOO_LARGE"], what + " exceeds the input byte cap before copying", details={"limit": max_bytes, "actual": byte_length})
        copied = bytes(value)
        if len(copied) > max_bytes:
            raise DomainCageError(ERROR["INPUT_TOO_LARGE"], what + " exceeds the input byte cap", details={"limit": max_bytes, "actual": len(copied)})
        try:
            decoded = copied.decode("utf-8", "strict")
        except UnicodeDecodeError as error:
            raise DomainCageError(ERROR["INVALID_UTF8"], what + " is not valid UTF-8", error.start)
        reject_surrogates(decoded)
        return decoded
    raise DomainCageError(ERROR["INVALID_INPUT"], what + " must be str, bytes, bytearray, or memoryview")
