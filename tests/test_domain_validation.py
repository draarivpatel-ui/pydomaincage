"""Hostname syntax, IDNA, dot, length, and policy validation tests."""
from __future__ import annotations

import unittest

from helpers import DomainCageTestCase
from pydomaincage import DomainCageError, DomainPolicy, STRICT_POLICY, normalize_domain, parse_domain, to_unicode


VALID_CASES = [
    ("python.org", "python.org"),
    ("www.python.org", "www.python.org"),
    ("WWW.PYTHON.ORG", "www.python.org"),
    ("a.b.python.org", "a.b.python.org"),
    ("a-b.python.org", "a-b.python.org"),
    ("a1.python.org", "a1.python.org"),
    ("1a.python.org", "1a.python.org"),
    ("x.python.org", "x.python.org"),
    ("very-long-label-within-boundary.python.org", "very-long-label-within-boundary.python.org"),
    ("münchen.de", "xn--mnchen-3ya.de"),
    ("MÜNCHEN.DE", "xn--mnchen-3ya.de"),
    ("xn--mnchen-3ya.de", "xn--mnchen-3ya.de"),
    ("XN--MNCHEN-3YA.DE", "xn--mnchen-3ya.de"),
    ("ψυχή.gr", "xn--jxa9bgc.gr"),
    ("дом.ru", "xn--d1aqf.ru"),
    ("اختبار.sa", "xn--mgbachtv.sa"),
    ("מבחן.il", "xn--5dbmtg.il"),
    ("日本語.jp", "xn--wgv71a119e.jp"),
    ("テスト.jp", "xn--zckzah.jp"),
    ("한국어.kr", "xn--3e0bk47br7k.kr"),
    ("हिन्दी.in", "xn--j2bd4cyah0f.in"),
    ("食ライ.jp", "xn--eck9gv481a.jp"),
    ("a.भारत", "a.xn--h2brj9c"),
    ("bücher.de", "xn--bcher-kva.de"),
    ("faß.de", "xn--fa-hia.de"),
]

INVALID_CASES = [
    ("", "PYDOMAINCAGE_EMPTY_DOMAIN"),
    (".python.org", "PYDOMAINCAGE_EMPTY_LABEL"),
    ("python..org", "PYDOMAINCAGE_EMPTY_LABEL"),
    ("python.org.", "PYDOMAINCAGE_TRAILING_DOT"),
    ("-python.org", "PYDOMAINCAGE_HYPHEN_POSITION"),
    ("python-.org", "PYDOMAINCAGE_HYPHEN_POSITION"),
    ("ab--cd.org", "PYDOMAINCAGE_HYPHEN_POSITION"),
    ("ab---cd.org", "PYDOMAINCAGE_HYPHEN_POSITION"),
    ("python.123", "PYDOMAINCAGE_NUMERIC_TLD"),
    ("www。python。org", "PYDOMAINCAGE_DOT_VARIANT"),
    ("www．python．org", "PYDOMAINCAGE_DOT_VARIANT"),
    ("www｡python｡org", "PYDOMAINCAGE_DOT_VARIANT"),
    ("www python.org", "PYDOMAINCAGE_WHITESPACE"),
    ("www\tpython.org", "PYDOMAINCAGE_CONTROL_CHARACTER"),
    ("www\npython.org", "PYDOMAINCAGE_CONTROL_CHARACTER"),
    ("www\rpython.org", "PYDOMAINCAGE_CONTROL_CHARACTER"),
    ("www\0python.org", "PYDOMAINCAGE_CONTROL_CHARACTER"),
    ("www\x7fpython.org", "PYDOMAINCAGE_CONTROL_CHARACTER"),
    ("www\x80python.org", "PYDOMAINCAGE_CONTROL_CHARACTER"),
    ("www\u00a0python.org", "PYDOMAINCAGE_WHITESPACE"),
    ("www\u2000python.org", "PYDOMAINCAGE_WHITESPACE"),
    ("www\u2028python.org", "PYDOMAINCAGE_WHITESPACE"),
    ("www\u2029python.org", "PYDOMAINCAGE_WHITESPACE"),
    ("www\u200bpython.org", "PYDOMAINCAGE_INVISIBLE_CHARACTER"),
    ("www\u200cpython.org", "PYDOMAINCAGE_INVISIBLE_JOINER"),
    ("www\u200dpython.org", "PYDOMAINCAGE_INVISIBLE_JOINER"),
    ("www\u200epython.org", "PYDOMAINCAGE_BIDI_CHARACTER"),
    ("www\u200fpython.org", "PYDOMAINCAGE_BIDI_CHARACTER"),
    ("www\u061cpython.org", "PYDOMAINCAGE_BIDI_CHARACTER"),
    ("www\u202apython.org", "PYDOMAINCAGE_BIDI_CHARACTER"),
    ("www\u202epython.org", "PYDOMAINCAGE_BIDI_CHARACTER"),
    ("www\u2066python.org", "PYDOMAINCAGE_BIDI_CHARACTER"),
    ("www\u2069python.org", "PYDOMAINCAGE_BIDI_CHARACTER"),
    ("www\ufeffpython.org", "PYDOMAINCAGE_INVISIBLE_CHARACTER"),
    ("www%2epython.org", "PYDOMAINCAGE_PERCENT_ENCODED"),
    ("user@python.org", "PYDOMAINCAGE_USERINFO"),
    ("python.org/path", "PYDOMAINCAGE_URL_SMUGGLING"),
    ("python.org\\path", "PYDOMAINCAGE_URL_SMUGGLING"),
    ("python.org?query", "PYDOMAINCAGE_URL_SMUGGLING"),
    ("python.org#fragment", "PYDOMAINCAGE_URL_SMUGGLING"),
    ("python.org:443", "PYDOMAINCAGE_INVALID_CHARACTER"),
    ("[python.org]", "PYDOMAINCAGE_INVALID_IP_LITERAL"),
    ("www_python.org", "PYDOMAINCAGE_INVALID_CHARACTER"),
    ("www+python.org", "PYDOMAINCAGE_INVALID_CHARACTER"),
    ("www=python.org", "PYDOMAINCAGE_INVALID_CHARACTER"),
    ("www,python.org", "PYDOMAINCAGE_INVALID_CHARACTER"),
    ("www!python.org", "PYDOMAINCAGE_INVALID_CHARACTER"),
    ("www😀python.org", "PYDOMAINCAGE_INVALID_CHARACTER"),
    ("www©python.org", "PYDOMAINCAGE_INVALID_CHARACTER"),
    ("Ａpython.org", "PYDOMAINCAGE_INVALID_CHARACTER"),
    ("www\ue000python.org", "PYDOMAINCAGE_INVALID_UNICODE"),
    ("www\ufdd0python.org", "PYDOMAINCAGE_INVALID_UNICODE"),
    ("pаypal.com", "PYDOMAINCAGE_MIXED_SCRIPT"),
    ("xn--pypal-4ve.com", "PYDOMAINCAGE_MIXED_SCRIPT"),
    ("xn--.org", "PYDOMAINCAGE_HYPHEN_POSITION"),
    ("xn--0.org", "PYDOMAINCAGE_PUNYCODE_INVALID"),
    ("xn--abc!.org", "PYDOMAINCAGE_INVALID_CHARACTER"),
]


class GeneratedValidDomainTests(DomainCageTestCase):
    pass


def make_valid(case):
    def test(self):
        result = parse_domain(case[0])
        self.assertTrue(result.ok, [(item.code, item.message) for item in result.findings])
        self.assertEqual(result.ascii, case[1])
        self.assertEqual(normalize_domain(case[0]), case[1])
    return test


for index, case in enumerate(VALID_CASES):
    setattr(GeneratedValidDomainTests, "test_valid_%03d" % index, make_valid(case))


class GeneratedInvalidDomainTests(DomainCageTestCase):
    pass


def make_invalid(case):
    def test(self):
        result = parse_domain(case[0])
        self.assertFalse(result.ok)
        self.assertCodeIn(case[1], result.findings)
        with self.assertRaises(DomainCageError) as caught:
            normalize_domain(case[0])
        self.assertEqual(caught.exception.code, case[1])
    return test


for index, case in enumerate(INVALID_CASES):
    setattr(GeneratedInvalidDomainTests, "test_invalid_%03d" % index, make_invalid(case))


class BoundaryTests(DomainCageTestCase):
    def test_label_length_63_valid(self):
        label = "a" * 63
        self.assertTrue(parse_domain(label + ".org").ok)

    def test_label_length_64_invalid(self):
        label = "a" * 64
        result = parse_domain(label + ".org")
        self.assertFalse(result.ok)
        self.assertCodeIn("PYDOMAINCAGE_LABEL_TOO_LONG", result.findings)

    def test_total_length_253_valid(self):
        domain = ".".join(("a" * 63, "b" * 63, "c" * 63, "d" * 61))
        self.assertEqual(len(domain), 253)
        self.assertTrue(parse_domain(domain).ok)

    def test_total_length_254_invalid(self):
        domain = ".".join(("a" * 63, "b" * 63, "c" * 63, "d" * 62))
        self.assertEqual(len(domain), 254)
        result = parse_domain(domain)
        self.assertFalse(result.ok)
        self.assertCodeIn("PYDOMAINCAGE_DOMAIN_TOO_LONG", result.findings)

    def test_127_single_character_labels_valid_wire_boundary(self):
        domain = ".".join(["a"] * 127)
        self.assertEqual(len(domain), 253)
        self.assertTrue(parse_domain(domain).ok)

    def test_128_labels_invalid(self):
        domain = ".".join(["a"] * 128)
        result = parse_domain(domain)
        self.assertFalse(result.ok)
        self.assertTrue(any(f.code in ("PYDOMAINCAGE_TOO_MANY_LABELS", "PYDOMAINCAGE_DOMAIN_TOO_LONG") for f in result.findings))

    def test_custom_max_labels(self):
        policy = STRICT_POLICY.replace(max_labels=2)
        result = parse_domain("a.b.python.org", policy)
        self.assertFalse(result.ok)
        self.assertCodeIn("PYDOMAINCAGE_TOO_MANY_LABELS", result.findings)

    def test_custom_max_name_octets(self):
        policy = STRICT_POLICY.replace(max_name_octets=10)
        result = parse_domain("www.python.org", policy)
        self.assertFalse(result.ok)
        self.assertCodeIn("PYDOMAINCAGE_DOMAIN_TOO_LONG", result.findings)

    def test_custom_label_octets(self):
        policy = STRICT_POLICY.replace(max_label_octets=3)
        result = parse_domain("www.python.org", policy)
        self.assertFalse(result.ok)
        self.assertCodeIn("PYDOMAINCAGE_LABEL_TOO_LONG", result.findings)

    def test_max_input_bytes_str(self):
        policy = STRICT_POLICY.replace(max_input_bytes=4)
        with self.assertRaises(DomainCageError) as caught:
            parse_domain("python.org", policy)
        self.assertEqual(caught.exception.code, "PYDOMAINCAGE_INPUT_TOO_LARGE")

    def test_max_input_bytes_bytearray_pre_copy(self):
        policy = STRICT_POLICY.replace(max_input_bytes=4)
        data = bytearray(b"python.org")
        with self.assertRaises(DomainCageError) as caught:
            parse_domain(data, policy)
        self.assertEqual(caught.exception.code, "PYDOMAINCAGE_INPUT_TOO_LARGE")

    def test_max_input_bytes_memoryview_pre_copy(self):
        policy = STRICT_POLICY.replace(max_input_bytes=4)
        view = memoryview(bytearray(b"python.org"))
        with self.assertRaises(DomainCageError) as caught:
            parse_domain(view, policy)
        self.assertEqual(caught.exception.code, "PYDOMAINCAGE_INPUT_TOO_LARGE")

    def test_memoryview_mutation_after_copy_does_not_change_result(self):
        backing = bytearray(b"www.python.org")
        view = memoryview(backing)
        result = parse_domain(view)
        backing[0] = ord("x")
        self.assertEqual(result.original, "www.python.org")

    def test_allow_trailing_dot_policy(self):
        policy = STRICT_POLICY.replace(allow_trailing_dot=True)
        result = parse_domain("www.python.org.", policy)
        self.assertTrue(result.ok)
        self.assertTrue(result.trailing_dot)
        self.assertEqual(result.ascii, "www.python.org")
        self.assertTrue(any(f.code == "PYDOMAINCAGE_TRAILING_DOT" and f.severity == "warning" for f in result.findings))

    def test_unicode_dot_normalization_policy(self):
        policy = STRICT_POLICY.replace(allow_unicode_dot_normalization=True)
        result = parse_domain("www。python。org", policy)
        self.assertTrue(result.ok)
        self.assertEqual(result.ascii, "www.python.org")
        self.assertTrue(any(f.code == "PYDOMAINCAGE_DOT_VARIANT" and f.severity == "warning" for f in result.findings))

    def test_unicode_dot_normalization_off_by_default(self):
        result = parse_domain("www。python。org")
        self.assertFalse(result.ok)

    def test_allow_underscore_policy(self):
        policy = STRICT_POLICY.replace(allow_underscore=True)
        self.assertTrue(parse_domain("_dmarc.python.org", policy).ok)
        self.assertFalse(parse_domain("_dmarc.python.org").ok)

    def test_require_ascii_input_policy(self):
        policy = STRICT_POLICY.replace(require_ascii_input=True)
        result = parse_domain("münchen.de", policy)
        self.assertFalse(result.ok)
        self.assertCodeIn("PYDOMAINCAGE_INVALID_CHARACTER", result.findings)

    def test_allow_numeric_tld_policy(self):
        policy = STRICT_POLICY.replace(allow_numeric_tld=True)
        self.assertTrue(parse_domain("python.123", policy).ok)

    def test_min_labels_policy(self):
        policy = STRICT_POLICY.replace(min_labels=2)
        self.assertFalse(parse_domain("python", policy).ok)
        self.assertTrue(parse_domain("python.org", policy).ok)

    def test_to_unicode_preserves_unicode_presentation(self):
        self.assertEqual(to_unicode("münchen.de"), "münchen.de")

    def test_unicode_nfc_composition(self):
        result = parse_domain("e\u0301xample.org")
        if result.ok:
            self.assertEqual(result.unicode_labels[0], "\u00e9xample")
        else:
            self.assertCodeIn("PYDOMAINCAGE_INVALID_CHARACTER", result.findings)

    def test_invalid_unicode_scalar_input_raises_before_result(self):
        with self.assertRaises(DomainCageError) as caught:
            parse_domain("www\ud800python.org")
        self.assertEqual(caught.exception.code, "PYDOMAINCAGE_UNPAIRED_SURROGATE")


class GeneratedLengthSweepTests(DomainCageTestCase):
    pass


def make_label_length(length):
    def test(self):
        result = parse_domain(("a" * length) + ".org")
        self.assertEqual(result.ok, length <= 63)
    return test


for length in (1, 2, 3, 8, 16, 31, 32, 33, 48, 62, 63, 64, 65, 80, 120):
    setattr(GeneratedLengthSweepTests, "test_label_length_%03d" % length, make_label_length(length))


class GeneratedAsciiCharacterTests(DomainCageTestCase):
    pass


def make_ascii_char(character):
    def test(self):
        value = "ww" + character + "w.python.org"
        result = parse_domain(value)
        allowed = character.isalnum() and character.isascii() or character == "-"
        if character == "-":
            allowed = True
        self.assertEqual(result.ok, bool(allowed), character)
    return test


for index, character in enumerate("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-!#$%&'*+,/;<=>?@[\\]^_`{|}~"):
    setattr(GeneratedAsciiCharacterTests, "test_ascii_character_%03d" % index, make_ascii_char(character))


class PolicyValidationTests(DomainCageTestCase):
    def test_policy_bool_type_validated(self):
        with self.assertRaises(DomainCageError):
            DomainPolicy(allow_trailing_dot=1)

    def test_policy_int_type_validated(self):
        with self.assertRaises(DomainCageError):
            DomainPolicy(max_labels=1.5)

    def test_policy_label_limit_capped(self):
        with self.assertRaises(DomainCageError):
            DomainPolicy(max_label_octets=64)

    def test_policy_name_limit_capped(self):
        with self.assertRaises(DomainCageError):
            DomainPolicy(max_name_octets=254)

    def test_policy_label_count_capped(self):
        with self.assertRaises(DomainCageError):
            DomainPolicy(max_labels=128)

    def test_policy_protected_entry_type(self):
        with self.assertRaises(DomainCageError):
            DomainPolicy(protected_domains=("python.org", 3))

    def test_policy_protected_entry_whitespace(self):
        with self.assertRaises(DomainCageError):
            DomainPolicy(protected_domains=(" python.org",))

    def test_policy_allowlist_string_is_one_entry(self):
        policy = DomainPolicy(allowlist="python.org")
        self.assertEqual(policy.allowlist, ("python.org",))


if __name__ == "__main__":
    unittest.main()
