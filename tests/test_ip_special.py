"""IP literal recognition and internal or special-use namespace blocking tests."""
from __future__ import annotations

import unittest

from helpers import DomainCageTestCase
from pydomaincage import (
    STRICT_POLICY,
    classify_special_use,
    detect_ip_literal,
    is_internal_domain,
    is_metadata_hostname,
    is_special_use_domain,
    parse_domain,
    validate_sni_hostname,
    DomainCageError,
)


IPV4_VALID_CASES = [
    ("0.0.0.0", "0.0.0.0"),
    ("1.2.3.4", "1.2.3.4"),
    ("127.0.0.1", "127.0.0.1"),
    ("255.255.255.255", "255.255.255.255"),
    ("127.1", "127.0.0.1"),
    ("127.0.1", "127.0.0.1"),
    ("10.256", "10.0.1.0"),
    ("2130706433", "127.0.0.1"),
    ("0", "0.0.0.0"),
    ("4294967295", "255.255.255.255"),
    ("0x7f000001", "127.0.0.1"),
    ("0x7f.1", "127.0.0.1"),
    ("0x7f.0x1", "127.0.0.1"),
    ("0177.0.0.1", "127.0.0.1"),
    ("0177.1", "127.0.0.1"),
    ("127.01", "127.0.0.1"),
    ("127.001", "127.0.0.1"),
]


class GeneratedIpv4Tests(DomainCageTestCase):
    pass


def make_ipv4(case):
    def test(self):
        info = detect_ip_literal(case[0])
        self.assertTrue(info.is_ip_literal, info.to_dict())
        self.assertEqual(info.version, 4)
        self.assertEqual(info.canonical, case[1])
    return test


for index, case in enumerate(IPV4_VALID_CASES):
    setattr(GeneratedIpv4Tests, "test_ipv4_%03d" % index, make_ipv4(case))


IPV4_INVALID_CASES = [
    "256.1.1.1", "1.256.1.1", "1.1.256.1", "1.1.1.256",
    "1.2.3.4.5", "1..2", ".1.2.3", "1.2.3.", "09", "099.1.1.1",
    "0x", "0x100000000", "0xzz", "4294967296", "99999999999999999999",
    "08.1.1.1", "0x1.0x1000000",
]


class GeneratedIpv4InvalidTests(DomainCageTestCase):
    pass


def make_ipv4_invalid(value):
    def test(self):
        info = detect_ip_literal(value)
        self.assertFalse(info.is_ip_literal)
        self.assertTrue(info.invalid or not info.is_ip_literal)
        result = parse_domain(value)
        self.assertFalse(result.ok)
    return test


for index, value in enumerate(IPV4_INVALID_CASES):
    setattr(GeneratedIpv4InvalidTests, "test_ipv4_invalid_%03d" % index, make_ipv4_invalid(value))


IPV6_VALID_CASES = [
    ("::1", "::1"),
    ("::", "::"),
    ("2001:db8::1", "2001:db8::1"),
    ("2001:0db8:0000:0000:0000:0000:0000:0001", "2001:db8::1"),
    ("fe80::abcd", "fe80::abcd"),
    ("::ffff:127.0.0.1", "::ffff:127.0.0.1"),
    ("64:ff9b::192.0.2.1", "64:ff9b::c000:201"),
    ("[::1]", "::1"),
    ("[2001:db8::1]", "2001:db8::1"),
]


class GeneratedIpv6Tests(DomainCageTestCase):
    pass


def make_ipv6(case):
    def test(self):
        info = detect_ip_literal(case[0])
        self.assertTrue(info.is_ip_literal, info.to_dict())
        self.assertEqual(info.version, 6)
        self.assertEqual(info.canonical, case[1])
        self.assertEqual(info.bracketed, case[0].startswith("["))
    return test


for index, case in enumerate(IPV6_VALID_CASES):
    setattr(GeneratedIpv6Tests, "test_ipv6_%03d" % index, make_ipv6(case))


IPV6_INVALID_CASES = [
    ":::", "1::2::3", "gggg::", "12345::", "2001:db8:::1", "[::1", "::1]",
    "[gggg::]", "fe80::1%eth0", "2001:db8::1/64", "[::1]x",
]


class GeneratedIpv6InvalidTests(DomainCageTestCase):
    pass


def make_ipv6_invalid(value):
    def test(self):
        info = detect_ip_literal(value)
        self.assertFalse(info.is_ip_literal)
        self.assertTrue(info.invalid)
    return test


for index, value in enumerate(IPV6_INVALID_CASES):
    setattr(GeneratedIpv6InvalidTests, "test_ipv6_invalid_%03d" % index, make_ipv6_invalid(value))


DOMAIN_IP_REJECTION_CASES = [case[0] for case in IPV4_VALID_CASES] + [case[0] for case in IPV6_VALID_CASES]


class GeneratedDomainIpRejectionTests(DomainCageTestCase):
    pass


def make_domain_ip(value):
    def test(self):
        result = parse_domain(value)
        self.assertFalse(result.ok)
        self.assertCodeIn("PYDOMAINCAGE_IP_LITERAL", result.findings)
    return test


for index, value in enumerate(DOMAIN_IP_REJECTION_CASES):
    if value not in ("0",):
        setattr(GeneratedDomainIpRejectionTests, "test_domain_ip_%03d" % index, make_domain_ip(value))


class IpPolicyTests(DomainCageTestCase):
    def test_sni_rejects_ipv4_shorthand(self):
        with self.assertRaises(DomainCageError) as caught:
            validate_sni_hostname("2130706433")
        self.assertEqual(caught.exception.code, "PYDOMAINCAGE_IP_LITERAL")

    def test_sni_rejects_ipv6_mapped(self):
        with self.assertRaises(DomainCageError):
            validate_sni_hostname("::ffff:127.0.0.1")

    def test_non_dns_policy_can_classify_ip(self):
        policy = STRICT_POLICY.replace(require_dns_hostname=False, block_ip_literals=False)
        result = parse_domain("127.0.0.1", policy)
        self.assertTrue(result.ok)
        self.assertTrue(result.ip_literal)
        self.assertEqual(result.ip_canonical, "127.0.0.1")

    def test_ambiguous_octal_marked(self):
        info = detect_ip_literal("0177.0.0.1")
        self.assertTrue(info.ambiguous)
        self.assertIn("octal", info.forms)

    def test_hex_marked(self):
        info = detect_ip_literal("0x7f000001")
        self.assertTrue(info.ambiguous)
        self.assertIn("hexadecimal", info.forms)


SPECIAL_BLOCK_CASES = [
    ("localhost", "PYDOMAINCAGE_SPECIAL_USE"),
    ("foo.localhost", "PYDOMAINCAGE_SPECIAL_USE"),
    ("deep.foo.localhost", "PYDOMAINCAGE_SPECIAL_USE"),
    ("host.local", "PYDOMAINCAGE_SPECIAL_USE"),
    ("printer.host.local", "PYDOMAINCAGE_SPECIAL_USE"),
    ("service.internal", "PYDOMAINCAGE_SPECIAL_USE"),
    ("host.home.arpa", "PYDOMAINCAGE_SPECIAL_USE"),
    ("deep.host.home.arpa", "PYDOMAINCAGE_SPECIAL_USE"),
    ("server.corp", "PYDOMAINCAGE_SPECIAL_USE"),
    ("host.lan", "PYDOMAINCAGE_SPECIAL_USE"),
    ("router.home", "PYDOMAINCAGE_SPECIAL_USE"),
    ("host.localdomain", "PYDOMAINCAGE_SPECIAL_USE"),
    ("app.intranet", "PYDOMAINCAGE_SPECIAL_USE"),
    ("secret.private", "PYDOMAINCAGE_SPECIAL_USE"),
    ("name.invalid", "PYDOMAINCAGE_SPECIAL_USE"),
    ("service.test", "PYDOMAINCAGE_SPECIAL_USE"),
    ("anything.example", "PYDOMAINCAGE_SPECIAL_USE"),
    ("service.onion", "PYDOMAINCAGE_SPECIAL_USE"),
    ("service.i2p", "PYDOMAINCAGE_SPECIAL_USE"),
    ("service.alt", "PYDOMAINCAGE_SPECIAL_USE"),
    ("in-addr.arpa", "PYDOMAINCAGE_SPECIAL_USE"),
    ("1.0.0.127.in-addr.arpa", "PYDOMAINCAGE_SPECIAL_USE"),
    ("ip6.arpa", "PYDOMAINCAGE_SPECIAL_USE"),
    ("1.0.ip6.arpa", "PYDOMAINCAGE_SPECIAL_USE"),
    ("example.com", "PYDOMAINCAGE_SPECIAL_USE"),
    ("example.net", "PYDOMAINCAGE_SPECIAL_USE"),
    ("example.org", "PYDOMAINCAGE_SPECIAL_USE"),
    ("metadata", "PYDOMAINCAGE_METADATA_HOST"),
    ("instance-data", "PYDOMAINCAGE_METADATA_HOST"),
    ("metadata.google.internal", "PYDOMAINCAGE_METADATA_HOST"),
    ("metadata.azure.internal", "PYDOMAINCAGE_METADATA_HOST"),
    ("metadata.tencentyun.com", "PYDOMAINCAGE_METADATA_HOST"),
    ("metadata.packet.net", "PYDOMAINCAGE_METADATA_HOST"),
]


class GeneratedSpecialUseTests(DomainCageTestCase):
    pass


def make_special(case):
    def test(self):
        result = parse_domain(case[0])
        self.assertFalse(result.ok)
        self.assertCodeIn(case[1], result.findings)
    return test


for index, case in enumerate(SPECIAL_BLOCK_CASES):
    setattr(GeneratedSpecialUseTests, "test_special_%03d" % index, make_special(case))


CLASSIFICATION_CASES = [
    ("localhost", "internal", True, False),
    ("foo.localhost", "internal", True, False),
    ("host.local", "internal", True, False),
    ("host.home.arpa", "internal", True, False),
    ("name.invalid", "special-use", False, False),
    ("service.test", "special-use", False, False),
    ("anything.example", "documentation", False, False),
    ("example.com", "documentation", False, False),
    ("service.onion", "special-use", False, False),
    ("in-addr.arpa", "reverse-dns", True, False),
    ("ip6.arpa", "reverse-dns", True, False),
    ("metadata", "metadata", True, True),
    ("metadata.google.internal", "metadata", True, True),
    ("metadata.tencentyun.com", "metadata", True, True),
]


class GeneratedClassificationTests(DomainCageTestCase):
    pass


def make_classification(case):
    def test(self):
        result = classify_special_use(case[0])
        self.assertIsNotNone(result)
        self.assertEqual(result["kind"], case[1])
        self.assertEqual(is_internal_domain(case[0]), case[2])
        self.assertEqual(is_metadata_hostname(case[0]), case[3])
        self.assertTrue(is_special_use_domain(case[0]))
    return test


for index, case in enumerate(CLASSIFICATION_CASES):
    setattr(GeneratedClassificationTests, "test_classification_%03d" % index, make_classification(case))


class SpecialPolicyTests(DomainCageTestCase):
    def test_block_special_use_false_allows_localhost(self):
        policy = STRICT_POLICY.replace(block_special_use=False)
        self.assertTrue(parse_domain("localhost", policy).ok)

    def test_block_metadata_false_still_special_use(self):
        policy = STRICT_POLICY.replace(block_metadata=False)
        result = parse_domain("metadata.google.internal", policy)
        self.assertFalse(result.ok)
        self.assertCodeIn("PYDOMAINCAGE_SPECIAL_USE", result.findings)

    def test_block_both_false_allows_metadata(self):
        policy = STRICT_POLICY.replace(block_metadata=False, block_special_use=False)
        self.assertTrue(parse_domain("metadata.google.internal", policy).ok)

    def test_public_domain_not_special(self):
        self.assertIsNone(classify_special_use("python.org"))
        self.assertFalse(is_special_use_domain("python.org"))

    def test_suffix_confusion_not_special(self):
        self.assertIsNone(classify_special_use("notlocalhost.com"))
        self.assertIsNone(classify_special_use("localhostify.com"))
        self.assertIsNone(classify_special_use("myinternal.com"))


if __name__ == "__main__":
    unittest.main()
