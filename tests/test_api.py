"""Public API, typed error, policy, and immutability tests."""
from __future__ import annotations

import dataclasses
import unittest

from helpers import DomainCageTestCase
from pydomaincage import (
    EMAIL_DOMAIN_POLICY,
    HOST_HEADER_POLICY,
    POLICY_PRESET_NAMES,
    SNI_POLICY,
    STRICT_POLICY,
    TENANT_POLICY,
    DomainCageError,
    DomainPolicy,
    Finding,
    assess_threat,
    audit_host_header,
    confusable_skeleton,
    get_policy,
    is_confusable_with,
    normalize_domain,
    parse_domain,
    resolve_policy,
    terminal_safe,
    to_ascii,
    to_unicode,
    validate_sni_hostname,
)


class PublicApiTests(DomainCageTestCase):
    def test_normalize_ascii_domain(self):
        self.assertEqual(normalize_domain("WWW.PYTHON.ORG"), "www.python.org")

    def test_normalize_unicode_domain_to_ascii(self):
        self.assertEqual(normalize_domain("münchen.de"), "xn--mnchen-3ya.de")

    def test_to_ascii_alias(self):
        self.assertEqual(to_ascii("münchen.de"), "xn--mnchen-3ya.de")

    def test_to_unicode_round_trip(self):
        self.assertEqual(to_unicode("xn--mnchen-3ya.de"), "münchen.de")

    def test_parse_result_fields(self):
        result = parse_domain("www.python.org")
        self.assertTrue(result.ok)
        self.assertEqual(result.ascii, "www.python.org")
        self.assertEqual(result.labels, ("www", "python", "org"))
        self.assertEqual(result.unicode_labels, ("www", "python", "org"))
        self.assertEqual(result.findings, ())

    def test_parse_error_result_not_raise(self):
        result = parse_domain("127.0.0.1")
        self.assertFalse(result.ok)
        self.assertIsNone(result.ascii)
        self.assertCodeIn("PYDOMAINCAGE_IP_LITERAL", result.findings)

    def test_normalize_raises_typed_error(self):
        with self.assertRaises(DomainCageError) as caught:
            normalize_domain("127.0.0.1")
        self.assertEqual(caught.exception.code, "PYDOMAINCAGE_IP_LITERAL")
        self.assertIn("IP literal", caught.exception.detail)

    def test_error_has_offset(self):
        result = parse_domain("a..python.org")
        finding = result.first_error()
        self.assertIsNotNone(finding)
        with self.assertRaises(DomainCageError) as caught:
            result.raise_if_invalid()
        self.assertEqual(caught.exception.code, finding.code)
        self.assertEqual(caught.exception.offset, finding.offset)

    def test_bytes_input(self):
        self.assertEqual(normalize_domain(b"www.python.org"), "www.python.org")

    def test_bytearray_input(self):
        self.assertEqual(normalize_domain(bytearray(b"www.python.org")), "www.python.org")

    def test_memoryview_input(self):
        self.assertEqual(normalize_domain(memoryview(b"www.python.org")), "www.python.org")

    def test_invalid_utf8_bytes_raise(self):
        with self.assertRaises(DomainCageError) as caught:
            normalize_domain(b"\xff")
        self.assertEqual(caught.exception.code, "PYDOMAINCAGE_INVALID_UTF8")

    def test_invalid_input_type_raises(self):
        with self.assertRaises(DomainCageError) as caught:
            normalize_domain(42)
        self.assertEqual(caught.exception.code, "PYDOMAINCAGE_INVALID_INPUT")

    def test_sni_valid(self):
        self.assertEqual(validate_sni_hostname("www.python.org"), "www.python.org")

    def test_sni_rejects_ipv4(self):
        with self.assertRaises(DomainCageError) as caught:
            validate_sni_hostname("127.0.0.1")
        self.assertEqual(caught.exception.code, "PYDOMAINCAGE_IP_LITERAL")

    def test_sni_rejects_ipv6(self):
        with self.assertRaises(DomainCageError):
            validate_sni_hostname("[2001:db8::1]")

    def test_policy_presets_exist(self):
        for policy in (STRICT_POLICY, SNI_POLICY, TENANT_POLICY, HOST_HEADER_POLICY, EMAIL_DOMAIN_POLICY):
            self.assertIsInstance(policy, DomainPolicy)

    def test_get_policy_names(self):
        for name in POLICY_PRESET_NAMES:
            self.assertIsInstance(get_policy(name), DomainPolicy)

    def test_get_policy_unknown(self):
        with self.assertRaises(DomainCageError) as caught:
            get_policy("missing")
        self.assertEqual(caught.exception.code, "PYDOMAINCAGE_INVALID_POLICY")

    def test_resolve_policy_mapping(self):
        policy = resolve_policy({"allow_trailing_dot": True})
        self.assertTrue(policy.allow_trailing_dot)

    def test_policy_replace_validates_unknown(self):
        with self.assertRaises(DomainCageError):
            STRICT_POLICY.replace(no_such_option=True)

    def test_email_policy_min_labels(self):
        self.assertEqual(EMAIL_DOMAIN_POLICY.min_labels, 2)
        self.assertFalse(parse_domain("python", EMAIL_DOMAIN_POLICY).ok)
        self.assertTrue(parse_domain("python.org", EMAIL_DOMAIN_POLICY).ok)

    def test_host_header_policy_requires_ascii(self):
        self.assertTrue(HOST_HEADER_POLICY.require_ascii_input)
        self.assertFalse(audit_host_header("münchen.de").ok)

    def test_confusable_public_api(self):
        self.assertEqual(confusable_skeleton("pаypal"), "paypal")
        self.assertTrue(is_confusable_with("xn--pypal-4ve.com", "paypal.com"))

    def test_assess_threat_exact_subdomain_is_not_impersonation(self):
        assessment = assess_threat("login.paypal.com", ["paypal.com"])
        self.assertFalse(assessment.suspicious)

    def test_terminal_safe_neutralizes_controls(self):
        text = terminal_safe("a\x1b[31m\u202e\n")
        self.assertNotIn("\x1b", text)
        self.assertNotIn("\u202e", text)
        self.assertIn("\\x1b", text)
        self.assertIn("\\u202e", text)


class ImmutabilityTests(DomainCageTestCase):
    def test_policy_normal_assignment_fails(self):
        with self.assertRaises(dataclasses.FrozenInstanceError):
            STRICT_POLICY.max_labels = 1

    def test_policy_object_setattr_fails(self):
        with self.assertRaises(dataclasses.FrozenInstanceError):
            object.__setattr__(STRICT_POLICY, "max_labels", 1)

    def test_result_object_setattr_fails(self):
        result = parse_domain("www.python.org")
        with self.assertRaises(dataclasses.FrozenInstanceError):
            object.__setattr__(result, "ok", False)

    def test_finding_object_setattr_fails(self):
        finding = Finding("X", "message")
        with self.assertRaises(dataclasses.FrozenInstanceError):
            object.__setattr__(finding, "code", "Y")

    def test_host_result_object_setattr_fails(self):
        result = audit_host_header("www.python.org")
        with self.assertRaises(dataclasses.FrozenInstanceError):
            object.__setattr__(result, "ok", False)

    def test_policy_reinitialization_fails(self):
        policy = DomainPolicy()
        with self.assertRaises(dataclasses.FrozenInstanceError):
            policy.__init__()

    def test_result_findings_tuple(self):
        result = parse_domain("127.0.0.1")
        self.assertIsInstance(result.findings, tuple)
        with self.assertRaises(AttributeError):
            result.findings.append(Finding("X", "x"))

    def test_policy_protected_domains_copied(self):
        values = ["paypal.com"]
        policy = DomainPolicy(protected_domains=values)
        values.append("attacker.tld")
        self.assertEqual(policy.protected_domains, ("paypal.com",))

    def test_policy_collection_immutable(self):
        policy = DomainPolicy(protected_domains=("paypal.com",))
        with self.assertRaises(AttributeError):
            policy.protected_domains.append("x")

    def test_finding_details_mapping_immutable(self):
        finding = Finding("X", "message", details={"outer": {"inner": [1, 2]}})
        with self.assertRaises(TypeError):
            finding.details["outer"] = {}
        self.assertEqual(finding.details["outer"]["inner"], (1, 2))

    def test_finding_details_source_mutation_does_not_leak(self):
        nested = {"inner": [1]}
        finding = Finding("X", "message", details={"outer": nested})
        nested["inner"].append(2)
        self.assertEqual(finding.details["outer"]["inner"], (1,))

    def test_recursive_container_rejected(self):
        value = []
        value.append(value)
        with self.assertRaises(ValueError):
            Finding("X", "message", details={"bad": value})


if __name__ == "__main__":
    unittest.main()
