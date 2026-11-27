"""Script classification, homograph, confusable, typosquat, and brand threat tests."""
from __future__ import annotations

import unittest

from helpers import DomainCageTestCase
from pydomaincage import (
    STRICT_POLICY,
    analyze_label,
    assess_threat,
    confusable_skeleton,
    damerau_levenshtein,
    is_confusable_with,
    parse_domain,
    script_of_char,
)


SCRIPT_CASES = [
    ("a", "Latin"), ("z", "Latin"), ("é", "Latin"),
    ("а", "Cyrillic"), ("я", "Cyrillic"),
    ("α", "Greek"), ("ω", "Greek"),
    ("ա", "Armenian"), ("ֆ", "Armenian"),
    ("Ꭰ", "Cherokee"), ("Ᏼ", "Cherokee"),
    ("א", "Hebrew"), ("ת", "Hebrew"),
    ("ا", "Arabic"), ("ي", "Arabic"),
    ("中", "Han"), ("文", "Han"),
    ("あ", "Hiragana"), ("ん", "Hiragana"),
    ("ア", "Katakana"), ("ン", "Katakana"),
    ("한", "Hangul"), ("국", "Hangul"),
    ("क", "Devanagari"), ("ह", "Devanagari"),
    ("0", "Common"), ("-", "Common"), ("\u0301", "Inherited"),
]


class GeneratedScriptTests(DomainCageTestCase):
    pass


def make_script(case):
    def test(self):
        self.assertEqual(script_of_char(case[0]), case[1])
    return test


for index, case in enumerate(SCRIPT_CASES):
    setattr(GeneratedScriptTests, "test_script_%03d" % index, make_script(case))


SKELETON_CASES = [
    ("а", "a"), ("е", "e"), ("о", "o"), ("р", "p"), ("с", "c"), ("х", "x"), ("у", "y"), ("м", "m"), ("т", "t"),
    ("н", "h"), ("в", "b"), ("к", "k"), ("і", "i"), ("ј", "j"), ("ѕ", "s"), ("ԁ", "d"),
    ("α", "a"), ("β", "b"), ("ε", "e"), ("ι", "i"), ("κ", "k"), ("ο", "o"), ("ρ", "p"), ("τ", "t"), ("υ", "u"), ("χ", "x"), ("ω", "w"),
    ("օ", "o"), ("հ", "h"), ("ս", "s"), ("վ", "v"), ("ն", "n"), ("ց", "c"),
    ("Ꭰ", "a"), ("Ꭲ", "i"), ("Ꭴ", "u"), ("Ꮟ", "s"), ("Ꮮ", "l"), ("Ꮿ", "y"),
    ("0", "o"), ("1", "l"), ("3", "e"), ("4", "a"), ("5", "s"), ("7", "t"), ("8", "b"), ("9", "g"),
    ("pаypal", "paypal"), ("xn--test", "xn--test"), ("münchen", "munchen"), ("ＡＢＣ", "abc"),
]


class GeneratedSkeletonTests(DomainCageTestCase):
    pass


def make_skeleton(case):
    def test(self):
        self.assertEqual(confusable_skeleton(case[0]), case[1])
    return test


for index, case in enumerate(SKELETON_CASES):
    setattr(GeneratedSkeletonTests, "test_skeleton_%03d" % index, make_skeleton(case))


MIXED_CASES = [
    ("pаypal", True),
    ("paypаl", True),
    ("pαypal", True),
    ("gοogle", True),
    ("micrοsoft", True),
    ("аmazon", True),
    ("арріе", False),
    ("python", False),
    ("münchen", False),
    ("日本語", False),
    ("食ライ", False),
    ("テスト", False),
    ("한국어", False),
    ("دوم", False),
]


class GeneratedMixedScriptTests(DomainCageTestCase):
    pass


def make_mixed(case):
    def test(self):
        analysis = analyze_label(case[0])
        self.assertEqual(analysis.mixed_script, case[1], analysis.to_dict())
    return test


for index, case in enumerate(MIXED_CASES):
    setattr(GeneratedMixedScriptTests, "test_mixed_%03d" % index, make_mixed(case))


class HomographAnalysisTests(DomainCageTestCase):
    def test_cyrillic_latin_homograph_detected(self):
        analysis = analyze_label("pаypal")
        self.assertTrue(analysis.mixed_script)
        self.assertTrue(analysis.visually_latin)
        self.assertEqual(analysis.skeleton, "paypal")

    def test_whole_script_confusable_detected(self):
        analysis = analyze_label("арріе")
        self.assertFalse(analysis.mixed_script)
        self.assertTrue(analysis.whole_script_latin_confusable)
        self.assertEqual(analysis.skeleton, "appie")

    def test_latin_idn_not_false_positive(self):
        analysis = analyze_label("münchen")
        self.assertFalse(analysis.confusable)

    def test_zwj_latin_context_detected(self):
        analysis = analyze_label("py\u200dthon")
        self.assertTrue(analysis.joiner_findings)
        self.assertTrue(analysis.confusable)

    def test_zwnj_latin_context_detected(self):
        analysis = analyze_label("py\u200cthon")
        self.assertTrue(analysis.joiner_findings)

    def test_bidi_latin_rtl_rejected_in_domain(self):
        result = parse_domain("abcאלpython.org")
        self.assertFalse(result.ok)
        self.assertTrue(any(f.code in ("PYDOMAINCAGE_BIDI_RULE", "PYDOMAINCAGE_MIXED_SCRIPT") for f in result.findings))

    def test_strict_domain_blocks_mixed_script(self):
        result = parse_domain("pаypal.com")
        self.assertFalse(result.ok)
        self.assertCodeIn("PYDOMAINCAGE_MIXED_SCRIPT", result.findings)

    def test_strict_domain_blocks_ace_encoded_mixed_script(self):
        result = parse_domain("xn--pypal-4ve.com")
        self.assertFalse(result.ok)
        self.assertCodeIn("PYDOMAINCAGE_MIXED_SCRIPT", result.findings)

    def test_custom_policy_can_allow_mixed_script(self):
        policy = STRICT_POLICY.replace(block_mixed_script=False, block_whole_script_confusable=False)
        result = parse_domain("pаypal.com", policy)
        self.assertTrue(result.ok, [f.code for f in result.findings])

    def test_confusable_with_unicode_candidate(self):
        self.assertTrue(is_confusable_with("pаypal.com", "paypal.com"))

    def test_confusable_with_ace_candidate(self):
        self.assertTrue(is_confusable_with("xn--pypal-4ve.com", "paypal.com"))

    def test_confusable_digit_substitution(self):
        self.assertTrue(is_confusable_with("paypa1.com", "paypal.com"))

    def test_not_confusable_distinct_domain(self):
        self.assertFalse(is_confusable_with("python.org", "paypal.com"))

    def test_exact_domain_confusable_api_true(self):
        self.assertTrue(is_confusable_with("paypal.com", "paypal.com"))

    def test_skeleton_input_cap(self):
        with self.assertRaises(Exception):
            confusable_skeleton("a" * 600)


DISTANCE_CASES = [
    ("paypal", "paypal", 0),
    ("paypal", "paypa1", 1),
    ("paypal", "paypl", 1),
    ("paypal", "paypall", 1),
    ("paypal", "payapl", 1),
    ("paypal", "pyapal", 1),
    ("paypal", "paypalx", 1),
    ("paypal", "xpaypal", 1),
    ("paypal", "payxxpal", 2),
    ("paypal", "palpay", 2),
    ("python", "python", 0),
    ("python", "pythno", 1),
    ("python", "pytho", 1),
    ("python", "pythoon", 1),
    ("python", "ruby", 6),
]


class GeneratedDistanceTests(DomainCageTestCase):
    pass


def make_distance(case):
    def test(self):
        self.assertEqual(damerau_levenshtein(case[0], case[1]), case[2])
    return test


for index, case in enumerate(DISTANCE_CASES):
    setattr(GeneratedDistanceTests, "test_distance_%03d" % index, make_distance(case))


THREAT_POSITIVE_CASES = [
    ("xn--pypal-4ve.com", "confusable"),
    ("pаypal.com", "confusable"),
    ("paypa1.com", "confusable"),
    ("paypal.evil.com", "brand_impersonation"),
    ("login.paypal.com.attacker.tld", "brand_impersonation"),
    ("paypal.com.attacker.tld", "brand_impersonation"),
    ("paypa1-login.com", "brand_impersonation"),
    ("paypall.com", "typosquat"),
    ("paypl.com", "typosquat"),
    ("pyapal.com", "typosquat"),
]


class GeneratedThreatPositiveTests(DomainCageTestCase):
    pass


def make_threat_positive(case):
    def test(self):
        assessment = assess_threat(case[0], ["paypal.com"])
        self.assertTrue(assessment.suspicious, assessment.to_dict())
        self.assertIn(case[1], [match.kind for match in assessment.matches])
    return test


for index, case in enumerate(THREAT_POSITIVE_CASES):
    setattr(GeneratedThreatPositiveTests, "test_threat_positive_%03d" % index, make_threat_positive(case))


THREAT_NEGATIVE_CASES = [
    "paypal.com",
    "www.paypal.com",
    "login.paypal.com",
    "deep.login.paypal.com",
    "python.org",
    "completely-unrelated.net",
]


class GeneratedThreatNegativeTests(DomainCageTestCase):
    pass


def make_threat_negative(value):
    def test(self):
        assessment = assess_threat(value, ["paypal.com"], max_edit_distance=1)
        self.assertFalse(assessment.suspicious, assessment.to_dict())
    return test


for index, value in enumerate(THREAT_NEGATIVE_CASES):
    setattr(GeneratedThreatNegativeTests, "test_threat_negative_%03d" % index, make_threat_negative(value))


class ProtectedPolicyTests(DomainCageTestCase):
    def test_parse_protected_confusable_error(self):
        policy = STRICT_POLICY.replace(protected_domains=("paypal.com",), block_mixed_script=False, block_whole_script_confusable=False)
        result = parse_domain("xn--pypal-4ve.com", policy)
        self.assertFalse(result.ok)
        self.assertCodeIn("PYDOMAINCAGE_CONFUSABLE", result.findings)

    def test_parse_protected_typosquat_error(self):
        policy = STRICT_POLICY.replace(protected_domains=("paypal.com",))
        result = parse_domain("paypall.com", policy)
        self.assertFalse(result.ok)
        self.assertCodeIn("PYDOMAINCAGE_TYPOSQUAT", result.findings)

    def test_parse_protected_brand_error(self):
        policy = STRICT_POLICY.replace(protected_domains=("paypal.com",))
        result = parse_domain("login.paypal.com.attacker.tld", policy)
        self.assertFalse(result.ok)
        self.assertCodeIn("PYDOMAINCAGE_BRAND_IMPERSONATION", result.findings)

    def test_parse_protected_exact_ok(self):
        policy = STRICT_POLICY.replace(protected_domains=("paypal.com",))
        self.assertTrue(parse_domain("paypal.com", policy).ok)

    def test_parse_protected_subdomain_ok(self):
        policy = STRICT_POLICY.replace(protected_domains=("paypal.com",))
        self.assertTrue(parse_domain("login.paypal.com", policy).ok)

    def test_block_confusables_false_is_warningless_ok(self):
        policy = STRICT_POLICY.replace(protected_domains=("paypal.com",), block_confusables=False, block_mixed_script=False, block_whole_script_confusable=False)
        result = parse_domain("xn--pypal-4ve.com", policy)
        self.assertTrue(result.ok)


if __name__ == "__main__":
    unittest.main()
