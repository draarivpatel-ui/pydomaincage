"""TLS wildcard, allowlist, suffix confusion, and HTTP Host header tests."""
from __future__ import annotations

import unittest

from helpers import DomainCageTestCase
from pydomaincage import (
    DomainCageError,
    HOST_HEADER_POLICY,
    audit_host_header,
    match_tls_wildcard,
    matches_allowlist,
    validate_tls_wildcard_pattern,
)


WILDCARD_TRUE_CASES = [
    ("*.python.org", "www.python.org"),
    ("*.python.org", "api.python.org"),
    ("*.python.org", "x.python.org"),
    ("*.python.org", "xn--mnchen-3ya.python.org"),
    ("*.example.co.uk", "www.example.co.uk"),
    ("*.a-b.python.org", "x.a-b.python.org"),
]


class GeneratedWildcardTrueTests(DomainCageTestCase):
    pass


def make_wild_true(case):
    def test(self):
        self.assertTrue(match_tls_wildcard(case[0], case[1]))
    return test


for index, case in enumerate(WILDCARD_TRUE_CASES):
    setattr(GeneratedWildcardTrueTests, "test_wild_true_%03d" % index, make_wild_true(case))


WILDCARD_FALSE_CASES = [
    ("*.python.org", "python.org"),
    ("*.python.org", "a.b.python.org"),
    ("*.python.org", "deep.api.python.org"),
    ("*.python.org", "notpython.org"),
    ("*.python.org", "python.org.evil.com"),
    ("*.python.org", "www.python.org.evil.com"),
    ("*.python.org", "www.notpython.org"),
    ("*.example.co.uk", "example.co.uk"),
    ("*.example.co.uk", "a.b.example.co.uk"),
]


class GeneratedWildcardFalseTests(DomainCageTestCase):
    pass


def make_wild_false(case):
    def test(self):
        self.assertFalse(match_tls_wildcard(case[0], case[1]))
    return test


for index, case in enumerate(WILDCARD_FALSE_CASES):
    setattr(GeneratedWildcardFalseTests, "test_wild_false_%03d" % index, make_wild_false(case))


WILDCARD_INVALID_CASES = [
    "f*.python.org",
    "*foo.python.org",
    "foo*.python.org",
    "w*w.python.org",
    "**.python.org",
    "*.com",
    "*.org",
    "*.co.uk",
    "*.com.au",
    "*.co.jp",
    "*",
    "*.",
    "*.python",
    "a.*.python.org",
    "python.org",
    "xn--*.python.org",
    "*.xn--*",
    "*.*.python.org",
    "†.python.org",
]


class GeneratedWildcardInvalidTests(DomainCageTestCase):
    pass


def make_wild_invalid(value):
    def test(self):
        with self.assertRaises(DomainCageError) as caught:
            validate_tls_wildcard_pattern(value)
        self.assertIn(caught.exception.code, ("PYDOMAINCAGE_WILDCARD_INVALID", "PYDOMAINCAGE_PUBLIC_SUFFIX_WILDCARD"))
    return test


for index, value in enumerate(WILDCARD_INVALID_CASES):
    setattr(GeneratedWildcardInvalidTests, "test_wild_invalid_%03d" % index, make_wild_invalid(value))


class WildcardExplicitTests(DomainCageTestCase):
    def test_wildcard_normalizes_parent_case(self):
        self.assertEqual(validate_tls_wildcard_pattern("*.PYTHON.ORG"), "*.python.org")

    def test_wildcard_public_suffix_error_code(self):
        with self.assertRaises(DomainCageError) as caught:
            validate_tls_wildcard_pattern("*.co.uk")
        self.assertEqual(caught.exception.code, "PYDOMAINCAGE_PUBLIC_SUFFIX_WILDCARD")

    def test_wildcard_partial_error_code(self):
        with self.assertRaises(DomainCageError) as caught:
            validate_tls_wildcard_pattern("f*.python.org")
        self.assertEqual(caught.exception.code, "PYDOMAINCAGE_WILDCARD_INVALID")

    def test_wildcard_match_invalid_host_raises(self):
        with self.assertRaises(DomainCageError):
            match_tls_wildcard("*.python.org", "bad..python.org")

    def test_multi_tenant_public_suffix_wildcards_rejected(self):
        suffixes = (
            "github.io",
            "appspot.com",
            "vercel.app",
            "pages.dev",
            "workers.dev",
            "netlify.app",
            "herokuapp.com",
        )
        for suffix in suffixes:
            with self.subTest(suffix=suffix):
                with self.assertRaises(DomainCageError) as caught:
                    validate_tls_wildcard_pattern("*." + suffix)
                self.assertEqual(caught.exception.code, "PYDOMAINCAGE_PUBLIC_SUFFIX_WILDCARD")

    def test_psl_wildcard_rule_parent_rejected(self):
        with self.assertRaises(DomainCageError) as caught:
            validate_tls_wildcard_pattern("*.instance.compute.amazonaws.com")
        self.assertEqual(caught.exception.code, "PYDOMAINCAGE_PUBLIC_SUFFIX_WILDCARD")

    def test_psl_exception_rule_parent_can_be_a_tenant_root(self):
        self.assertEqual(validate_tls_wildcard_pattern("*.city.kawasaki.jp"), "*.city.kawasaki.jp")

    def test_multi_tenant_customer_root_wildcard_accepted(self):
        self.assertEqual(validate_tls_wildcard_pattern("*.example.github.io"), "*.example.github.io")

    def test_public_suffix_snapshot_metadata_exposed(self):
        import pydomaincage as package

        self.assertRegex(package.PUBLIC_SUFFIX_SNAPSHOT_VERSION, r"^\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}_UTC$")
        self.assertRegex(package.PUBLIC_SUFFIX_SNAPSHOT_COMMIT, r"^[0-9a-f]{40}$")


ALLOWLIST_TRUE_CASES = [
    ("python.org", ("python.org",)),
    ("www.python.org", (".python.org",)),
    ("deep.api.python.org", (".python.org",)),
    ("api.python.org", ("*.python.org",)),
    ("x.python.org", ("*.python.org",)),
    ("python.org", ("other.net", "python.org")),
    ("www.python.org", ("other.net", ".python.org")),
]


class GeneratedAllowlistTrueTests(DomainCageTestCase):
    pass


def make_allow_true(case):
    def test(self):
        self.assertTrue(matches_allowlist(case[0], case[1]))
    return test


for index, case in enumerate(ALLOWLIST_TRUE_CASES):
    setattr(GeneratedAllowlistTrueTests, "test_allow_true_%03d" % index, make_allow_true(case))


ALLOWLIST_FALSE_CASES = [
    ("www.python.org", ("python.org",)),
    ("notpython.org", ("python.org",)),
    ("python.org.evil.com", ("python.org",)),
    ("python.org", (".python.org",)),
    ("python.org", ("*.python.org",)),
    ("deep.api.python.org", ("*.python.org",)),
    ("notexample.com", ("example.com",)),
    ("evilexample.com", (".example.com",)),
    ("example.com.evil.net", (".example.com",)),
]


class GeneratedAllowlistFalseTests(DomainCageTestCase):
    pass


def make_allow_false(case):
    def test(self):
        self.assertFalse(matches_allowlist(case[0], case[1]))
    return test


for index, case in enumerate(ALLOWLIST_FALSE_CASES):
    setattr(GeneratedAllowlistFalseTests, "test_allow_false_%03d" % index, make_allow_false(case))


ALLOWLIST_INVALID_CASES = [
    "", ".", "*", "f*.python.org", "a.*.python.org", "bad..python.org", ".bad..python.org", "*.com",
]


class GeneratedAllowlistInvalidTests(DomainCageTestCase):
    pass


def make_allow_invalid(value):
    def test(self):
        with self.assertRaises(DomainCageError):
            matches_allowlist("www.python.org", [value])
    return test


for index, value in enumerate(ALLOWLIST_INVALID_CASES):
    setattr(GeneratedAllowlistInvalidTests, "test_allow_invalid_%03d" % index, make_allow_invalid(value))


HOST_VALID_CASES = [
    ("python.org", "python.org", None),
    ("www.python.org", "www.python.org", None),
    ("python.org:1", "python.org", 1),
    ("python.org:80", "python.org", 80),
    ("python.org:443", "python.org", 443),
    ("python.org:65535", "python.org", 65535),
    ("WWW.PYTHON.ORG:443", "www.python.org", 443),
]


class GeneratedHostValidTests(DomainCageTestCase):
    pass


def make_host_valid(case):
    def test(self):
        result = audit_host_header(case[0])
        self.assertTrue(result.ok, [f.code for f in result.findings])
        self.assertEqual(result.normalized_host, case[1])
        self.assertEqual(result.port, case[2])
    return test


for index, case in enumerate(HOST_VALID_CASES):
    setattr(GeneratedHostValidTests, "test_host_valid_%03d" % index, make_host_valid(case))


HOST_INVALID_CASES = [
    "", ":80", "python.org:", "python.org:abc", "python.org:080", "python.org:00",
    "python.org:0", "python.org:65536", "python.org:99999", "python.org:-1", "python.org:+80",
    "python.org: 80", " python.org", "python.org ", "python.org\t", "python.org\r", "python.org\n",
    "python.org\r\nevil", "user@python.org", "user:pass@python.org", "python%2eorg",
    "python.org/path", "python.org?x", "python.org#x", "[::1]", "::1", "127.0.0.1",
    "127.0.0.1:80", "example.com", "localhost", "metadata.google.internal", "bad..python.org",
    "python.org:443:80", "[::1", "[::1]x", "xn--pypal-4ve.com", "münchen.de",
]


class GeneratedHostInvalidTests(DomainCageTestCase):
    pass


def make_host_invalid(value):
    def test(self):
        result = audit_host_header(value)
        self.assertFalse(result.ok, value)
        self.assertTrue(result.findings)
    return test


for index, value in enumerate(HOST_INVALID_CASES):
    setattr(GeneratedHostInvalidTests, "test_host_invalid_%03d" % index, make_host_invalid(value))


class HostExplicitTests(DomainCageTestCase):
    def test_duplicate_identical_host_detected(self):
        result = audit_host_header(("python.org", "python.org"))
        self.assertFalse(result.ok)
        self.assertCodeIn("PYDOMAINCAGE_DUPLICATE_HOST", result.findings)

    def test_conflicting_host_detected(self):
        result = audit_host_header(("python.org", "www.python.org"))
        self.assertFalse(result.ok)
        self.assertCodeIn("PYDOMAINCAGE_CONFLICTING_HOST", result.findings)

    def test_duplicate_three_values_detected(self):
        result = audit_host_header(("python.org", "python.org", "python.org"))
        self.assertFalse(result.ok)
        self.assertCodeIn("PYDOMAINCAGE_DUPLICATE_HOST", result.findings)

    def test_port_leading_zero_code(self):
        result = audit_host_header("python.org:080")
        self.assertCodeIn("PYDOMAINCAGE_PORT_INVALID", result.findings)

    def test_userinfo_code(self):
        result = audit_host_header("user@python.org")
        self.assertCodeIn("PYDOMAINCAGE_USERINFO", result.findings)

    def test_crlf_code(self):
        result = audit_host_header("python.org\r\nx")
        self.assertCodeIn("PYDOMAINCAGE_CONTROL_CHARACTER", result.findings)

    def test_allowlist_accepts_subdomain(self):
        result = audit_host_header("api.python.org", allowlist=[".python.org"])
        self.assertTrue(result.ok, [f.code for f in result.findings])

    def test_allowlist_rejects_suffix_confusion(self):
        result = audit_host_header("notpython.org", allowlist=["python.org"])
        self.assertFalse(result.ok)
        self.assertCodeIn("PYDOMAINCAGE_HOST_NOT_ALLOWED", result.findings)

    def test_allowlist_rejects_other_host(self):
        result = audit_host_header("www.ruby-lang.org", allowlist=[".python.org", "python.org"])
        self.assertFalse(result.ok)
        self.assertCodeIn("PYDOMAINCAGE_HOST_NOT_ALLOWED", result.findings)

    def test_sequence_limit(self):
        with self.assertRaises(DomainCageError):
            audit_host_header(tuple("python.org" for _ in range(17)))

    def test_bytes_host(self):
        self.assertTrue(audit_host_header(b"python.org").ok)

    def test_memoryview_host(self):
        self.assertTrue(audit_host_header(memoryview(b"python.org")).ok)

    def test_empty_sequence(self):
        result = audit_host_header(())
        self.assertFalse(result.ok)
        self.assertCodeIn("PYDOMAINCAGE_EMPTY_DOMAIN", result.findings)

    def test_policy_object(self):
        self.assertTrue(audit_host_header("python.org", HOST_HEADER_POLICY).ok)


if __name__ == "__main__":
    unittest.main()
