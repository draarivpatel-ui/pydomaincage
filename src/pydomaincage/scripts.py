"""Unicode script classification, joiner checks, bidi checks, and confusable skeletons."""
from __future__ import annotations

import unicodedata
from typing import Iterable, Tuple

from .errors import ERROR_CODES as ERROR
from .errors import DomainCageError
from .model import Finding, LabelAnalysis

SCRIPT_RANGES = (
    ("Latin", ((0x0041, 0x005A), (0x0061, 0x007A), (0x00C0, 0x024F), (0x1E00, 0x1EFF), (0x2C60, 0x2C7F), (0xA720, 0xA7FF), (0xAB30, 0xAB6F))),
    ("Greek", ((0x0370, 0x03FF), (0x1F00, 0x1FFF))),
    ("Armenian", ((0x0530, 0x058F),)),
    ("Hebrew", ((0x0590, 0x05FF),)),
    ("Arabic", ((0x0600, 0x06FF), (0x0750, 0x077F), (0x08A0, 0x08FF), (0xFB50, 0xFDFF), (0xFE70, 0xFEFF))),
    ("Devanagari", ((0x0900, 0x097F), (0xA8E0, 0xA8FF))),
    ("Cyrillic", ((0x0400, 0x052F), (0x2DE0, 0x2DFF), (0xA640, 0xA69F))),
    ("Cherokee", ((0x13A0, 0x13FF), (0xAB70, 0xABBF))),
    ("Hiragana", ((0x3040, 0x309F),)),
    ("Katakana", ((0x30A0, 0x30FF), (0x31F0, 0x31FF), (0xFF66, 0xFF9D))),
    ("Han", ((0x3400, 0x4DBF), (0x4E00, 0x9FFF), (0xF900, 0xFAFF), (0x20000, 0x2A6DF), (0x2A700, 0x2B73F), (0x2B740, 0x2B81F), (0x2B820, 0x2CEAF))),
    ("Hangul", ((0x1100, 0x11FF), (0x3130, 0x318F), (0xA960, 0xA97F), (0xAC00, 0xD7AF), (0xD7B0, 0xD7FF))),
)

INHERITED_RANGES = ((0x0300, 0x036F), (0x1AB0, 0x1AFF), (0x1DC0, 0x1DFF), (0x20D0, 0x20FF), (0xFE20, 0xFE2F))


def _in_ranges(codepoint: int, ranges: Iterable[Tuple[int, int]]) -> bool:
    for start, end in ranges:
        if start <= codepoint <= end:
            return True
    return False


def script_for_codepoint(codepoint: int) -> str:
    if type(codepoint) is not int or codepoint < 0 or codepoint > 0x10FFFF:
        return "Unknown"
    if _in_ranges(codepoint, INHERITED_RANGES):
        return "Inherited"
    for script, ranges in SCRIPT_RANGES:
        if _in_ranges(codepoint, ranges):
            return script
    if 0 <= codepoint <= 0x10FFFF and unicodedata.category(chr(codepoint)).startswith("L"):
        return "Unknown"
    return "Common"


def script_of_char(character: str) -> str:
    if type(character) is not str or len(character) != 1:
        raise DomainCageError(ERROR["INVALID_INPUT"], "script classification needs exactly one character")
    return script_for_codepoint(ord(character))


def scripts_for_label(label: str) -> Tuple[str, ...]:
    if type(label) is not str:
        raise DomainCageError(ERROR["INVALID_INPUT"], "label must be a string")
    scripts = set()
    for character in label:
        script = script_for_codepoint(ord(character))
        if script not in ("Common", "Inherited"):
            scripts.add(script)
    return tuple(sorted(scripts))


_CONFUSABLE_PAIRS = (
    ("а", "a"), ("е", "e"), ("о", "o"), ("р", "p"), ("с", "c"), ("х", "x"), ("у", "y"), ("м", "m"), ("т", "t"),
    ("н", "h"), ("в", "b"), ("к", "k"), ("і", "i"), ("ј", "j"), ("ѕ", "s"), ("ԁ", "d"), ("ԛ", "q"), ("ԝ", "w"), ("һ", "h"),
    ("є", "e"), ("ӏ", "l"), ("ԍ", "g"), ("ԝ", "w"), ("ғ", "f"), ("χ", "x"),
    ("α", "a"), ("β", "b"), ("γ", "y"), ("δ", "d"), ("ε", "e"), ("ζ", "z"), ("η", "n"), ("θ", "o"), ("ι", "i"),
    ("κ", "k"), ("λ", "x"), ("μ", "m"), ("ν", "v"), ("ο", "o"), ("π", "n"), ("ρ", "p"), ("σ", "o"), ("τ", "t"),
    ("υ", "u"), ("φ", "p"), ("ω", "w"),
    ("օ", "o"), ("ο", "o"), ("ո", "o"), ("հ", "h"), ("ր", "r"), ("ս", "s"), ("վ", "v"), ("ն", "n"), ("ց", "c"), ("ա", "a"), ("ե", "e"), ("մ", "m"),
    ("Ꭰ", "a"), ("Ꭲ", "i"), ("Ꭴ", "u"), ("Ꭶ", "g"), ("Ꭺ", "g"), ("Ꭽ", "h"), ("Ꭾ", "h"), ("Ꭿ", "h"), ("Ꮒ", "n"),
    ("Ꮑ", "n"), ("Ꮛ", "q"), ("Ꮟ", "s"), ("Ꮪ", "d"), ("Ꮮ", "l"), ("Ꮲ", "t"), ("Ꮴ", "z"), ("Ꮿ", "y"), ("Ᏺ", "y"),
    ("א", "a"), ("ו", "v"), ("י", "i"), ("ן", "n"), ("ר", "r"), ("ת", "t"),
    ("٠", "0"), ("١", "1"), ("٢", "2"), ("٣", "3"), ("٤", "4"), ("٥", "5"), ("٦", "6"), ("٧", "7"), ("٨", "8"), ("٩", "9"),
    ("۰", "0"), ("۱", "1"), ("۲", "2"), ("۳", "3"), ("۴", "4"), ("۵", "5"), ("۶", "6"), ("۷", "7"), ("۸", "8"), ("۹", "9"),
    ("0", "o"), ("1", "l"), ("3", "e"), ("4", "a"), ("5", "s"), ("7", "t"), ("8", "b"), ("9", "g"),
    ("０", "o"), ("１", "l"), ("３", "e"), ("４", "a"), ("５", "s"), ("７", "t"), ("８", "b"), ("９", "g"),
    ("ɑ", "a"), ("ɛ", "e"), ("ɡ", "g"), ("ɩ", "i"), ("ı", "i"), ("ȷ", "j"), ("ɭ", "l"),
    ("ɳ", "n"), ("ɵ", "o"), ("ʀ", "r"), ("ʈ", "t"), ("ʋ", "v"), ("ʌ", "v"), ("ƿ", "w"),
    ("ʏ", "y"), ("ℓ", "l"), ("ς", "s"),
)

CONFUSABLE_MAP = {}
for _source, _target in _CONFUSABLE_PAIRS:
    if _source not in CONFUSABLE_MAP:
        CONFUSABLE_MAP[_source] = _target
    _folded = _source.casefold()
    if _folded not in CONFUSABLE_MAP:
        CONFUSABLE_MAP[_folded] = _target
CONFUSABLE_MAP = dict(CONFUSABLE_MAP)


def confusable_skeleton(label: str, fold_digits: bool = True) -> str:
    """Return a conservative lowercase visual skeleton for a label or domain."""

    if type(label) is not str:
        raise DomainCageError(ERROR["INVALID_INPUT"], "label must be a string")
    try:
        encoded_length = len(label.encode("utf-8"))
    except UnicodeEncodeError as error:
        raise DomainCageError(ERROR["UNPAIRED_SURROGATE"], "label contains an unpaired surrogate", error.start)
    if encoded_length > 512:
        raise DomainCageError(ERROR["INPUT_TOO_LARGE"], "label exceeds the skeleton input cap", details={"limit": 512})
    normalized = unicodedata.normalize("NFKC", label).casefold()
    decomposed = unicodedata.normalize("NFD", normalized)
    output = []
    for character in decomposed:
        category = unicodedata.category(character)
        if category in ("Mn", "Me"):
            continue
        mapped = CONFUSABLE_MAP.get(character)
        if mapped is not None and (fold_digits or not ("0" <= character <= "9")):
            output.append(mapped)
        else:
            output.append(character)
    return "".join(output)


def joiner_findings(label: str) -> Tuple[Finding, ...]:
    if type(label) is not str:
        raise DomainCageError(ERROR["INVALID_INPUT"], "label must be a string")
    findings = []
    characters = list(label)
    for index, character in enumerate(characters):
        codepoint = ord(character)
        if codepoint not in (0x200C, 0x200D):
            continue
        previous = characters[index - 1] if index else ""
        following = characters[index + 1] if index + 1 < len(characters) else ""
        previous_script = script_for_codepoint(ord(previous)) if previous else "Common"
        following_script = script_for_codepoint(ord(following)) if following else "Common"
        joining_script = previous_script in ("Arabic", "Devanagari") or following_script in ("Arabic", "Devanagari")
        valid_context = (
            index > 0
            and index + 1 < len(characters)
            and joining_script
            and previous_script not in ("Latin", "Common")
            and following_script not in ("Latin", "Common")
        )
        if not valid_context:
            findings.append(Finding(
                ERROR["INVISIBLE_JOINER"],
                "invisible joiner appears outside a conservative joining-script context",
                "error",
                index,
                {"joiner": "ZWNJ" if codepoint == 0x200C else "ZWJ"},
            ))
    return tuple(findings)


def validate_bidi_label(label: str) -> bool:
    """Apply a conservative subset of the RFC 5893 bidi label rules."""

    if type(label) is not str or not label:
        return False
    directions = [unicodedata.bidirectional(character) for character in label]
    has_rtl = any(direction in ("R", "AL") for direction in directions)
    if not has_rtl:
        return True
    if directions[0] not in ("R", "AL"):
        return False
    if any(direction == "L" for direction in directions):
        return False
    end = len(directions) - 1
    while end >= 0 and directions[end] == "NSM":
        end -= 1
    if end < 0 or directions[end] not in ("R", "AL", "EN", "AN"):
        return False
    if "EN" in directions and "AN" in directions:
        return False
    return True


def _active_confusable_transform(label: str) -> bool:
    for character in label:
        compatibility = unicodedata.normalize("NFKC", character).casefold()
        ordinary = character.casefold()
        if len(compatibility) == 1 and compatibility in CONFUSABLE_MAP and compatibility != ordinary:
            return True
        if len(compatibility) == 1 and compatibility in CONFUSABLE_MAP and ord(character) > 0x7F:
            return True
        if compatibility != ordinary and len(compatibility) == 1 and ord(compatibility) < 0x80:
            return True
    return False


def analyze_label(label: str) -> LabelAnalysis:
    if type(label) is not str:
        raise DomainCageError(ERROR["INVALID_INPUT"], "label must be a string")
    scripts = scripts_for_label(label)
    skeleton = confusable_skeleton(label)
    ascii_lookalike = all(character == "-" or "a" <= character <= "z" or "0" <= character <= "9" for character in skeleton) and bool(skeleton)
    has_non_ascii = any(ord(character) > 0x7F for character in label)
    active_transform = _active_confusable_transform(label)
    joiners = joiner_findings(label)
    natural_east_asian = len(scripts) > 1 and all(script in ("Han", "Hiragana", "Katakana", "Hangul") for script in scripts)
    mixed_script = len(scripts) > 1 and not natural_east_asian
    whole_script_latin_confusable = len(scripts) == 1 and scripts[0] != "Latin" and has_non_ascii and ascii_lookalike
    visually_latin = ascii_lookalike and active_transform and has_non_ascii
    confusable = mixed_script or whole_script_latin_confusable or visually_latin or bool(joiners)
    return LabelAnalysis(
        label=label,
        scripts=scripts,
        skeleton=skeleton,
        ascii_lookalike=ascii_lookalike,
        mixed_script=mixed_script,
        whole_script_latin_confusable=whole_script_latin_confusable,
        visually_latin=visually_latin,
        joiner_findings=joiners,
        confusable=confusable,
    )
