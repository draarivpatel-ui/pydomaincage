"""Strict pure Python RFC 3492 Punycode encoder and decoder."""
from __future__ import annotations

from typing import List

from .errors import ERROR_CODES as ERROR
from .errors import DomainCageError

BASE = 36
TMIN = 1
TMAX = 26
SKEW = 38
DAMP = 700
INITIAL_BIAS = 72
INITIAL_N = 128
DELIMITER = "-"
MAXINT = (1 << 31) - 1


def _digit_to_basic(digit: int) -> str:
    return chr(digit + 22 + 75 * (1 if digit < 26 else 0))


def _basic_to_digit(codepoint: int) -> int:
    if 48 <= codepoint < 58:
        return 26 + codepoint - 48
    if 65 <= codepoint < 91:
        return codepoint - 65
    if 97 <= codepoint < 123:
        return codepoint - 97
    return BASE


def _adapt(delta: int, numpoints: int, firsttime: bool) -> int:
    delta = delta // DAMP if firsttime else delta // 2
    delta += delta // numpoints
    k = 0
    threshold = ((BASE - TMIN) * TMAX) // 2
    while delta > threshold:
        delta //= BASE - TMIN
        k += BASE
    return k + (((BASE - TMIN) + 1) * delta) // (delta + SKEW)


def _validate_input(input_value: str, max_bytes: int) -> None:
    if type(input_value) is not str:
        raise DomainCageError(ERROR["INVALID_INPUT"], "punycode input must be a string")
    try:
        byte_length = len(input_value.encode("utf-8"))
    except UnicodeEncodeError as error:
        raise DomainCageError(ERROR["UNPAIRED_SURROGATE"], "punycode input contains an unpaired surrogate", error.start)
    if byte_length > max_bytes:
        raise DomainCageError(ERROR["INPUT_TOO_LARGE"], "punycode input exceeds the byte cap", details={"limit": max_bytes, "actual": byte_length})


def _code_points(input_value: str, max_code_points: int) -> List[int]:
    points = []
    for index, character in enumerate(input_value):
        codepoint = ord(character)
        if 0xD800 <= codepoint <= 0xDFFF:
            raise DomainCageError(ERROR["UNPAIRED_SURROGATE"], "punycode input contains an unpaired surrogate", index)
        if codepoint > 0x10FFFF:
            raise DomainCageError(ERROR["INVALID_CODE_POINT"], "punycode input is outside the Unicode range", index)
        points.append(codepoint)
    if len(points) > max_code_points:
        raise DomainCageError(ERROR["RESOURCE_LIMIT"], "punycode input exceeds the code point cap", details={"limit": max_code_points, "actual": len(points)})
    return points


def _assert_scalar(codepoint: int, offset: int) -> None:
    if type(codepoint) is not int or codepoint < 0 or codepoint > 0x10FFFF or 0xD800 <= codepoint <= 0xDFFF:
        raise DomainCageError(ERROR["INVALID_CODE_POINT"], "decoded value is not a Unicode scalar value", offset)


def punycode_encode(input_value: str, max_bytes: int = 2048, max_code_points: int = 512) -> str:
    """Encode Unicode text with the RFC 3492 Bootstring parameters."""

    _validate_input(input_value, max_bytes)
    points = _code_points(input_value, max_code_points)
    output = []
    basic_points = [codepoint for codepoint in points if codepoint < 0x80]
    handled = len(basic_points)
    basic_count = handled
    output.extend(chr(codepoint) for codepoint in basic_points)
    if basic_count:
        output.append(DELIMITER)
    n = INITIAL_N
    delta = 0
    bias = INITIAL_BIAS

    while handled < len(points):
        m = MAXINT
        for codepoint in points:
            if codepoint >= n and codepoint < m:
                m = codepoint
        if m == MAXINT:
            raise DomainCageError(ERROR["INVALID_CODE_POINT"], "punycode encoder could not select a code point")
        current_length = handled + 1
        if m - n > (MAXINT - delta) // current_length:
            raise DomainCageError(ERROR["PUNYCODE_OVERFLOW"], "punycode encoder numeric overflow while selecting a code point")
        delta += (m - n) * current_length
        n = m
        for codepoint in points:
            if codepoint < n:
                delta += 1
                if delta > MAXINT:
                    raise DomainCageError(ERROR["PUNYCODE_OVERFLOW"], "punycode encoder numeric overflow in delta")
            if codepoint == n:
                q = delta
                k = BASE
                while True:
                    t = TMIN if k <= bias else (TMAX if k >= bias + TMAX else k - bias)
                    if q < t:
                        break
                    encoded_digit = t + ((q - t) % (BASE - t))
                    output.append(_digit_to_basic(encoded_digit))
                    q = (q - t) // (BASE - t)
                    k += BASE
                output.append(_digit_to_basic(q))
                bias = _adapt(delta, current_length, handled == basic_count)
                delta = 0
                handled += 1
        delta += 1
        n += 1
        if n > 0x10FFFF and handled < len(points):
            raise DomainCageError(ERROR["INVALID_CODE_POINT"], "punycode encoder passed the Unicode range")
    return "".join(output)


def punycode_decode(input_value: str, max_bytes: int = 2048, max_length: int = 512, strict: bool = True) -> str:
    """Decode Punycode with ASCII, overflow, scalar, and minimality checks."""

    _validate_input(input_value, max_bytes)
    if len(input_value) > max_length:
        raise DomainCageError(ERROR["PUNYCODE_INVALID"], "punycode input exceeds the length cap", details={"limit": max_length, "actual": len(input_value)})
    for index, character in enumerate(input_value):
        if ord(character) > 0x7F:
            raise DomainCageError(ERROR["PUNYCODE_INVALID"], "punycode input must be ASCII", index)

    output = []
    delimiter_index = input_value.rfind(DELIMITER)
    if delimiter_index < 0:
        delimiter_index = 0
    for index in range(delimiter_index):
        output.append(ord(input_value[index]))
    input_index = delimiter_index + 1 if delimiter_index > 0 else 0
    n = INITIAL_N
    i = 0
    bias = INITIAL_BIAS

    while input_index < len(input_value):
        oldi = i
        weight = 1
        k = BASE
        while True:
            if input_index >= len(input_value):
                raise DomainCageError(ERROR["PUNYCODE_INVALID"], "truncated generalized variable length integer", input_index)
            digit = _basic_to_digit(ord(input_value[input_index]))
            input_index += 1
            if digit >= BASE:
                raise DomainCageError(ERROR["PUNYCODE_INVALID"], "invalid punycode digit", input_index - 1)
            if digit > (MAXINT - i) // weight:
                raise DomainCageError(ERROR["PUNYCODE_OVERFLOW"], "punycode decoder numeric overflow in delta")
            i += digit * weight
            t = TMIN if k <= bias else (TMAX if k >= bias + TMAX else k - bias)
            if digit < t:
                break
            if weight > MAXINT // (BASE - t):
                raise DomainCageError(ERROR["PUNYCODE_OVERFLOW"], "punycode decoder numeric overflow in weight")
            weight *= BASE - t
            k += BASE

        out_length = len(output) + 1
        bias = _adapt(i - oldi, out_length, oldi == 0)
        n_increase = i // out_length
        if n_increase > MAXINT - n:
            raise DomainCageError(ERROR["PUNYCODE_OVERFLOW"], "punycode decoder numeric overflow in code point")
        n += n_increase
        position = i % out_length
        _assert_scalar(n, position)
        output.insert(position, n)
        i = position + 1

    for codepoint in output:
        _assert_scalar(codepoint, 0)
    decoded = "".join(chr(codepoint) for codepoint in output)
    if strict:
        round_trip = punycode_encode(decoded, max_bytes=max(4096, max_bytes), max_code_points=max(1024, len(output) + 1))
        if round_trip.lower() != input_value.lower():
            raise DomainCageError(ERROR["PUNYCODE_NONMINIMAL"], "punycode input is not the minimal Bootstring encoding", details={"round_trip": round_trip})
    return decoded
