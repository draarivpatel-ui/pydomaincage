"""Regression tests for adversarial red-team findings."""
from __future__ import annotations

import array
import unittest
from types import MappingProxyType

from helpers import DomainCageTestCase, run_cli
from pydomaincage import (
    STRICT_POLICY,
    DomainCageError,
    DomainPolicy,
    Finding,
    analyze_label,
    assess_threat,
    audit_host_header,
    confusable_skeleton,
    is_confusable_with,
    matches_allowlist,
    normalize_domain,
    parse_domain,
    validate_tls_wildcard_pattern,
)
from pydomaincage.scripts import validate_bidi_label


class PunycodeCanonicalizationRegressionTests(DomainCageTestCase):
    def test_ace_uppercase_unicode_decode_rejected(self):
        result = parse_domain("xn--7ba.de")
        self.assertFalse(result.ok)
        self.assertCodeIn("PYDOMAINCAGE_PUNYCODE_NONMINIMAL", result.findings)

    def test_ace_decomposed_unicode_decode_rejected(self):
        result = parse_domain("xn--e-xbb.de")
        self.assertFalse(result.ok)
        self.assertCodeIn("PYDOMAINCAGE_PUNYCODE_NONMINIMAL", result.findings)

    def test_canonical_lowercase_ace_still_valid(self):
        result = parse_domain("xn--4ca.de")
        self.assertTrue(result.ok, [f.code for f in result.findings])
        self.assertEqual(result.unicode, "ä.de")

    def test_leading_combining_mark_rejected(self):
        result = parse_domain("\u0301example.com")
        self.assertFalse(result.ok)
        self.assertCodeIn("PYDOMAINCAGE_INVALID_CHARACTER", result.findings)

    def test_combining_mark_after_hyphen_rejected(self):
        result = parse_domain("a-\u0301example.com")
        self.assertFalse(result.ok)
        self.assertCodeIn("PYDOMAINCAGE_INVALID_CHARACTER", result.findings)

    def test_combining_mark_after_letter_accepted(self):
        self.assertTrue(parse_domain("payp\u0300al.com").ok)


class HomographRegressionTests(DomainCageTestCase):
    def test_latin_alpha_apple_is_exact_confusable(self):
        self.assertEqual(analyze_label("ɑpple").skeleton, "apple")
        self.assertTrue(is_confusable_with("ɑpple.com", "apple.com"))
        self.assertTrue(is_confusable_with("xn--pple-p5b.com", "apple.com"))
        result = parse_domain("xn--pple-p5b.com")
        self.assertFalse(result.ok)
        self.assertCodeIn("PYDOMAINCAGE_VISUALLY_LATIN", result.findings)

    def test_unknown_script_mix_is_not_common(self):
        analysis = analyze_label("abcไทย")
        self.assertIn("Unknown", analysis.scripts)
        self.assertTrue(analysis.mixed_script)

    def test_bidi_strong_ltr_inside_rtl_rejected(self):
        for label in ("ابв1", "ابα1", "אבж1", "اΩ1", "ا中1"):
            self.assertFalse(validate_bidi_label(label), label)

    def test_bidi_valid_rtl_digit_endings_still_accepted(self):
        self.assertTrue(validate_bidi_label("اب123"))
        self.assertTrue(validate_bidi_label("א1"))

    def test_confusable_skeleton_rejects_unpaired_surrogate(self):
        with self.assertRaises(DomainCageError) as caught:
            confusable_skeleton("a\ud800")
        self.assertEqual(caught.exception.code, "PYDOMAINCAGE_UNPAIRED_SURROGATE")


class AllowlistAndWildcardRegressionTests(DomainCageTestCase):
    def test_policy_allowlist_rejects_public_suffix_star_com(self):
        policy = STRICT_POLICY.replace(enforce_allowlist=True, allowlist=("*.com",))
        result = parse_domain("foo.com", policy)
        self.assertFalse(result.ok)
        self.assertCodeIn("PYDOMAINCAGE_ALLOWLIST_INVALID", result.findings)

    def test_policy_allowlist_rejects_public_suffix_star_co_uk(self):
        policy = STRICT_POLICY.replace(enforce_allowlist=True, allowlist=("*.co.uk",))
        result = parse_domain("foo.co.uk", policy)
        self.assertFalse(result.ok)
        self.assertCodeIn("PYDOMAINCAGE_ALLOWLIST_INVALID", result.findings)

    def test_policy_allowlist_unicode_exact_normalized(self):
        policy = STRICT_POLICY.replace(enforce_allowlist=True, allowlist=("münchen.de",), block_special_use=False)
        self.assertTrue(parse_domain("xn--mnchen-3ya.de", policy).ok)

    def test_policy_allowlist_unicode_suffix_normalized(self):
        policy = STRICT_POLICY.replace(enforce_allowlist=True, allowlist=(".münchen.de",), block_special_use=False)
        self.assertTrue(parse_domain("www.xn--mnchen-3ya.de", policy).ok)

    def test_wildcard_invalid_utf8_bytes_is_typed_error(self):
        with self.assertRaises(DomainCageError) as caught:
            validate_tls_wildcard_pattern(b"\xff")
        self.assertEqual(caught.exception.code, "PYDOMAINCAGE_INVALID_UTF8")

    def test_allowlist_generator_is_bounded(self):
        def values():
            while True:
                yield "python.org"

        with self.assertRaises(DomainCageError) as caught:
            matches_allowlist("python.org", values())
        self.assertEqual(caught.exception.code, "PYDOMAINCAGE_RESOURCE_LIMIT")

    def test_cli_wildcard_policy_is_enforced(self):
        proc = run_cli("match-wildcard", "*.xn--mnchen-3ya.de", "www.münchen.de", "--policy", "host-header")
        self.assertEqual(proc.returncode, 1)
        self.assertIn(b"PYDOMAINCAGE_INVALID_CHARACTER", proc.stderr)


class InputAndImmutabilityRegressionTests(DomainCageTestCase):
    def test_noncontiguous_memoryview_rejected_before_copy(self):
        backing = bytearray(b"python.org")
        with self.assertRaises(DomainCageError) as caught:
            normalize_domain(memoryview(backing)[::2])
        self.assertEqual(caught.exception.code, "PYDOMAINCAGE_INVALID_INPUT")

    def test_nonbyte_memoryview_format_rejected_before_decode(self):
        view = memoryview(array.array("H", [0x0070, 0x0079]))
        with self.assertRaises(DomainCageError) as caught:
            normalize_domain(view)
        self.assertEqual(caught.exception.code, "PYDOMAINCAGE_INVALID_INPUT")

    def test_max_findings_zero_fails_closed(self):
        policy = STRICT_POLICY.replace(max_findings=0)
        result = parse_domain("127.0.0.1", policy)
        self.assertFalse(result.ok)
        self.assertCodeIn("PYDOMAINCAGE_RESOURCE_LIMIT", result.findings)
        self.assertEqual(result.findings[0].details["limit"], 0)

    def test_max_edit_distance_policy_aligned_with_assessor(self):
        with self.assertRaises(DomainCageError):
            DomainPolicy(max_edit_distance=11)

    def test_nested_bytearray_and_memoryview_details_are_copied_immutable(self):
        backing = bytearray(b"abc")
        finding = Finding("X", "message", details={"byte_array": bytearray(b"abc"), "view": memoryview(backing)})
        backing[0] = ord("x")
        self.assertEqual(finding.details["byte_array"], b"abc")
        self.assertEqual(finding.details["view"], b"abc")
        with self.assertRaises(TypeError):
            finding.details["byte_array"][0] = ord("x")

    def test_mapping_proxy_nested_list_is_frozen(self):
        finding = Finding("X", "message", details=MappingProxyType({"outer": [1]}))
        self.assertEqual(finding.details["outer"], (1,))

    def test_opaque_mutable_details_rejected(self):
        with self.assertRaises(TypeError):
            Finding("X", "message", details={"opaque": object()})


class HostHeaderRegressionTests(DomainCageTestCase):
    def permissive_ip_policy(self):
        return STRICT_POLICY.replace(block_ip_literals=False, require_dns_hostname=False)

    def test_unbracketed_ipv6_rejected_even_when_ip_literals_allowed(self):
        result = audit_host_header("::1", self.permissive_ip_policy())
        self.assertFalse(result.ok)
        self.assertCodeIn("PYDOMAINCAGE_INVALID_IP_LITERAL", result.findings)

    def test_bracketed_ipv6_normalized_with_brackets_when_allowed(self):
        result = audit_host_header("[::1]:80", self.permissive_ip_policy())
        self.assertTrue(result.ok, [f.code for f in result.findings])
        self.assertEqual(result.normalized_host, "[::1]")
        self.assertEqual(result.port, 80)

    def test_host_header_generator_is_bounded(self):
        def values():
            while True:
                yield "python.org"

        with self.assertRaises(DomainCageError) as caught:
            audit_host_header(values())
        self.assertEqual(caught.exception.code, "PYDOMAINCAGE_RESOURCE_LIMIT")

    def test_threat_protected_generator_is_bounded(self):
        def values():
            while True:
                yield "python.org"

        with self.assertRaises(DomainCageError) as caught:
            assess_threat("python.org", values())
        self.assertEqual(caught.exception.code, "PYDOMAINCAGE_RESOURCE_LIMIT")


if __name__ == "__main__":
    unittest.main()
