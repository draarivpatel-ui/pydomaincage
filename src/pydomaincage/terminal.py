"""Terminal output neutralization for hostile Unicode and control sequences."""
from __future__ import annotations

import unicodedata
from typing import Any


def terminal_safe(value: Any) -> str:
    """Render ANSI, C0, C1, format, bidi, and line separator characters inert."""

    output = []
    for character in str(value):
        codepoint = ord(character)
        if character == "\n":
            output.append("\\n")
        elif character == "\r":
            output.append("\\r")
        elif character == "\t":
            output.append("\\t")
        elif character == "\\":
            output.append("\\\\")
        elif codepoint < 0x20 or 0x7F <= codepoint <= 0x9F:
            output.append("\\x{:02x}".format(codepoint))
        elif codepoint in (0x2028, 0x2029) or unicodedata.category(character) == "Cf":
            if codepoint <= 0xFFFF:
                output.append("\\u{:04x}".format(codepoint))
            else:
                output.append("\\U{:08x}".format(codepoint))
        else:
            output.append(character)
    return "".join(output)


def neutralize_tree(value: Any) -> Any:
    """Recursively neutralize strings in JSON-ready data."""

    if isinstance(value, str):
        return terminal_safe(value)
    if isinstance(value, dict):
        return dict((terminal_safe(key), neutralize_tree(item)) for key, item in value.items())
    if isinstance(value, (list, tuple)):
        return [neutralize_tree(item) for item in value]
    return value
