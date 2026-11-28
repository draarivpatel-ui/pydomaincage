"""Resource bounds, CLI behavior, packaging, and repository hygiene tests."""
from __future__ import annotations

import json
import os
import subprocess
import unittest

from helpers import ROOT, DomainCageTestCase, run_cli
from pydomaincage import DomainCageError, assess_threat, parse_domain, terminal_safe


class CliTests(unittest.TestCase):
    def test_version(self):
        proc = run_cli("--version")
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout.strip(), b"1.0.0")

    def test_no_command_is_usage_error(self):
        proc = run_cli()
        self.assertEqual(proc.returncode, 2)
        self.assertIn(b"usage error", proc.stderr)

    def test_unknown_command_is_usage_error(self):
        proc = run_cli("bogus")
        self.assertEqual(proc.returncode, 2)
        self.assertNotIn(b"\x1b", proc.stderr)

    def test_audit_valid_stdin_json(self):
        proc = run_cli("audit", "-", "--json", input_data=b"www.python.org\n")
        self.assertEqual(proc.returncode, 0)
        payload = json.loads(proc.stdout.decode("ascii"))
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["ascii"], "www.python.org")

    def test_audit_ip_literal_stdin_exit_one(self):
        proc = run_cli("audit", "-", input_data=b"127.0.0.1\n")
        self.assertEqual(proc.returncode, 1)
        self.assertIn(b"PYDOMAINCAGE_IP_LITERAL", proc.stdout)

    def test_audit_hostile_whitespace_not_stripped(self):
        proc = run_cli("audit", "-", input_data=b"www.python.org \n")
        self.assertEqual(proc.returncode, 1)
        self.assertIn(b"ok=false", proc.stdout)

    def test_audit_multiline_input_rejected(self):
        proc = run_cli("audit", "-", input_data=b"www.python.org\nevil.org\n")
        self.assertEqual(proc.returncode, 1)

    def test_stdin_byte_bound(self):
        proc = run_cli("audit", "-", input_data=b"a" * 5000)
        self.assertEqual(proc.returncode, 1)
        self.assertIn(b"PYDOMAINCAGE_INPUT_TOO_LARGE", proc.stderr)

    def test_normalize_unicode(self):
        proc = run_cli("normalize", "münchen.de")
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout.strip(), b"xn--mnchen-3ya.de")

    def test_normalize_invalid_exit_one(self):
        proc = run_cli("normalize", "bad..python.org")
        self.assertEqual(proc.returncode, 1)
        self.assertIn(b"PYDOMAINCAGE_EMPTY_LABEL", proc.stderr)

    def test_check_host_valid(self):
        proc = run_cli("check-host", "www.python.org:443")
        self.assertEqual(proc.returncode, 0)
        self.assertIn(b"host=www.python.org", proc.stdout)
        self.assertIn(b"port=443", proc.stdout)

    def test_check_host_invalid_port(self):
        proc = run_cli("check-host", "www.python.org:080")
        self.assertEqual(proc.returncode, 1)
        self.assertIn(b"PYDOMAINCAGE_PORT_INVALID", proc.stdout)

    def test_check_sni_valid(self):
        proc = run_cli("check-sni", "www.python.org")
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout.strip(), b"www.python.org")

    def test_check_sni_ip_exit_one(self):
        proc = run_cli("check-sni", "127.0.0.1")
        self.assertEqual(proc.returncode, 1)

    def test_match_wildcard_true_exit_zero(self):
        proc = run_cli("match-wildcard", "*.python.org", "www.python.org")
        self.assertEqual(proc.returncode, 0)
        self.assertIn(b"match=true", proc.stdout)

    def test_match_wildcard_false_exit_one(self):
        proc = run_cli("match-wildcard", "*.python.org", "deep.www.python.org")
        self.assertEqual(proc.returncode, 1)
        self.assertIn(b"match=false", proc.stdout)

    def test_match_wildcard_invalid_exit_one(self):
        proc = run_cli("match-wildcard", "f*.python.org", "www.python.org")
        self.assertEqual(proc.returncode, 1)
        self.assertIn(b"PYDOMAINCAGE_WILDCARD_INVALID", proc.stderr)

    def test_confusable_exit_one(self):
        proc = run_cli("check-confusable", "xn--pypal-4ve.com", "paypal.com")
        self.assertEqual(proc.returncode, 1)
        self.assertIn(b"suspicious=true", proc.stdout)

    def test_confusable_negative_exit_zero(self):
        proc = run_cli("check-confusable", "python.org", "paypal.com")
        self.assertEqual(proc.returncode, 0)
        self.assertIn(b"suspicious=false", proc.stdout)

    def test_confusable_json(self):
        proc = run_cli("check-confusable", "xn--pypal-4ve.com", "paypal.com", "--json")
        self.assertEqual(proc.returncode, 1)
        payload = json.loads(proc.stdout.decode("ascii"))
        self.assertTrue(payload["suspicious"])

    def test_output_is_ascii_json(self):
        proc = run_cli("audit", "münchen.de", "--json")
        self.assertEqual(proc.returncode, 0)
        proc.stdout.decode("ascii")

    def test_audit_policy_email(self):
        proc = run_cli("audit", "python.org", "--policy", "email")
        self.assertEqual(proc.returncode, 0)

    def test_audit_policy_sni_rejects_localhost(self):
        proc = run_cli("audit", "localhost", "--policy", "sni")
        self.assertEqual(proc.returncode, 1)

    def test_normalize_policy_host_header_rejects_unicode(self):
        proc = run_cli("normalize", "münchen.de", "--policy", "host-header")
        self.assertEqual(proc.returncode, 1)

    def test_check_host_policy_strict(self):
        proc = run_cli("check-host", "python.org", "--policy", "strict")
        self.assertEqual(proc.returncode, 0)

    def test_match_wildcard_policy_tenant_accepted(self):
        proc = run_cli("match-wildcard", "*.python.org", "www.python.org", "--policy", "tenant")
        self.assertEqual(proc.returncode, 0)

    def test_confusable_policy_strict_accepted(self):
        proc = run_cli("check-confusable", "python.org", "paypal.com", "--policy", "strict")
        self.assertEqual(proc.returncode, 0)


class TerminalAndResourceTests(DomainCageTestCase):
    def test_terminal_safe_full_controls(self):
        hostile = "\x00\x1b\x7f\x85\u200b\u202e\u2028\u2029\ufeff"
        safe = terminal_safe(hostile)
        for character in hostile:
            self.assertNotIn(character, safe)
        self.assertIn("\\x1b", safe)
        self.assertIn("\\u200b", safe)
        self.assertIn("\\u2028", safe)

    def test_terminal_safe_backslash(self):
        self.assertEqual(terminal_safe("a\\b"), "a\\\\b")

    def test_huge_label_bounded(self):
        result = parse_domain("a" * 1000 + ".org")
        self.assertFalse(result.ok)
        self.assertTrue(any(f.code in ("PYDOMAINCAGE_LABEL_TOO_LONG", "PYDOMAINCAGE_DOMAIN_TOO_LONG") for f in result.findings))

    def test_many_labels_bounded(self):
        result = parse_domain(".".join("a" for _ in range(200)))
        self.assertFalse(result.ok)

    def test_threat_protected_list_cap(self):
        with self.assertRaises(DomainCageError) as caught:
            assess_threat("python.org", ["a%d.com" % index for index in range(1025)])
        self.assertEqual(caught.exception.code, "PYDOMAINCAGE_RESOURCE_LIMIT")

    def test_threat_edit_distance_cap(self):
        with self.assertRaises(DomainCageError):
            assess_threat("python.org", ["python.org"], max_edit_distance=11)

    def test_memoryview_input_is_copied_before_decode(self):
        backing = bytearray(b"python.org")
        result = parse_domain(memoryview(backing))
        backing[:] = b"xxxxxx.org"
        self.assertEqual(result.ascii, "python.org")

    def test_oversize_memoryview_rejected_before_copy(self):
        backing = bytearray(b"a" * 2000)
        with self.assertRaises(DomainCageError) as caught:
            parse_domain(memoryview(backing))
        self.assertEqual(caught.exception.code, "PYDOMAINCAGE_INPUT_TOO_LARGE")


class HygieneTests(unittest.TestCase):
    def tracked_files(self):
        try:
            output = subprocess.check_output(["git", "ls-files", "-z"], cwd=ROOT, stderr=subprocess.DEVNULL)
            files = [item.decode("utf-8") for item in output.split(b"\0") if item]
            if files:
                return files
        except Exception:
            pass
        files = []
        for base, dirs, names in os.walk(ROOT):
            dirs[:] = [name for name in dirs if name not in (".git", "__pycache__", "build", "dist") and not name.endswith(".egg-info")]
            for name in names:
                files.append(os.path.relpath(os.path.join(base, name), ROOT))
        return files

    def test_py_typed_present(self):
        self.assertTrue(os.path.exists(os.path.join(ROOT, "src", "pydomaincage", "py.typed")))

    def test_no_em_or_en_dash(self):
        for name in self.tracked_files():
            path = os.path.join(ROOT, name)
            if os.path.isfile(path):
                with open(path, "rb") as handle:
                    data = handle.read()
                self.assertNotIn("\u2014".encode("utf-8"), data, name)
                self.assertNotIn("\u2013".encode("utf-8"), data, name)

    def test_no_personal_paths_or_email(self):
        forbidden = [
            bytes((47, 85, 115, 101, 114, 115, 47)),
            bytes((64, 103, 109, 97, 105, 108, 46, 99, 111, 109)),
        ]
        for name in self.tracked_files():
            path = os.path.join(ROOT, name)
            if os.path.isfile(path):
                with open(path, "rb") as handle:
                    data = handle.read()
                for marker in forbidden:
                    self.assertNotIn(marker, data, name)

    def test_no_bytecode_or_cache_paths(self):
        for name in self.tracked_files():
            self.assertNotIn("__pycache__", name)
            self.assertFalse(name.endswith((".pyc", ".pyo")))
            self.assertNotIn(".egg-info", name)

    def test_no_nul_bytes(self):
        for name in self.tracked_files():
            path = os.path.join(ROOT, name)
            if os.path.isfile(path):
                with open(path, "rb") as handle:
                    self.assertNotIn(b"\0", handle.read(), name)

    def test_zero_runtime_dependencies(self):
        with open(os.path.join(ROOT, "pyproject.toml"), "r", encoding="utf-8") as handle:
            text = handle.read()
        self.assertIn("dependencies = []", text)

    def test_license_expression_covers_embedded_public_suffix_data(self):
        with open(os.path.join(ROOT, "pyproject.toml"), "r", encoding="utf-8") as handle:
            text = handle.read()
        self.assertIn('license = "MIT AND MPL-2.0"', text)
        self.assertIn('license-files = ["LICENSE", "PSL-MPL-2.0.txt"]', text)

    def test_no_tests_inside_package(self):
        package = os.path.join(ROOT, "src", "pydomaincage")
        for base, dirs, files in os.walk(package):
            for name in files:
                self.assertFalse(name.startswith("test_"), os.path.join(base, name))

    def test_no_network_or_subprocess_in_library(self):
        package = os.path.join(ROOT, "src", "pydomaincage")
        forbidden = ("urllib.request", "requests.", "subprocess", "socket.")
        for base, dirs, files in os.walk(package):
            for name in files:
                if name.endswith(".py"):
                    with open(os.path.join(base, name), "r", encoding="utf-8") as handle:
                        text = handle.read()
                    for marker in forbidden:
                        self.assertNotIn(marker, text, name)

    def test_python_files_compile_without_bytecode(self):
        for base, dirs, files in os.walk(ROOT):
            dirs[:] = [name for name in dirs if name not in (".git", "__pycache__", "build", "dist")]
            for name in files:
                if name.endswith(".py"):
                    path = os.path.join(base, name)
                    with open(path, "rb") as handle:
                        compile(handle.read(), path, "exec")

    def test_publish_workflow_hardened(self):
        with open(os.path.join(ROOT, ".github", "workflows", "publish.yml"), "r", encoding="utf-8") as handle:
            text = handle.read()
        self.assertIn("release:", text)
        self.assertIn("types: [published]", text)
        self.assertNotIn("workflow_dispatch", text)
        self.assertIn("environment:", text)
        self.assertIn("name: pypi", text)
        self.assertIn("id-token: write", text)
        self.assertRegex(text, r"pypa/gh-action-pypi-publish@[0-9a-f]{40}\b")

    def test_ci_matrix_and_dist_check(self):
        with open(os.path.join(ROOT, ".github", "workflows", "ci.yml"), "r", encoding="utf-8") as handle:
            text = handle.read()
        self.assertIn("ubuntu-24.04", text)
        for version in ("3.9", "3.10", "3.11", "3.12", "3.13"):
            self.assertIn(version, text)
        self.assertIn("python3 scripts/check_dist.py dist", text)

    def test_required_documents_exist(self):
        for name in ("README.md", "CONTRIBUTING.md", "SECURITY.md", "CHANGELOG.md", "LICENSE", "PSL-MPL-2.0.txt", "MANIFEST.in"):
            self.assertTrue(os.path.exists(os.path.join(ROOT, name)), name)

    def test_examples_exist(self):
        for name in ("basic_usage.py", "allowlist_and_wildcard.py", "host_header_and_confusable.py"):
            self.assertTrue(os.path.exists(os.path.join(ROOT, "examples", name)), name)

    def test_no_strip_in_cli_stdin_reader(self):
        with open(os.path.join(ROOT, "src", "pydomaincage", "cli.py"), "r", encoding="utf-8") as handle:
            text = handle.read()
        start = text.index("def _read_stdin")
        end = text.index("def _input_value")
        self.assertNotIn(".strip(", text[start:end])


if __name__ == "__main__":
    unittest.main()
