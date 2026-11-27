"""Shared test helpers."""
from __future__ import annotations

import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class DomainCageTestCase(unittest.TestCase):
    def assertCodeIn(self, expected, findings):
        codes = [finding.code for finding in findings]
        self.assertIn(expected, codes)

    def assertNoCode(self, forbidden, findings):
        codes = [finding.code for finding in findings]
        self.assertNotIn(forbidden, codes)


def cli_command(*args):
    env = os.environ.copy()
    env["PYTHONPATH"] = os.path.join(ROOT, "src")
    return [sys.executable, "-m", "pydomaincage"] + list(args), env


def run_cli(*args, input_data=b""):
    command, env = cli_command(*args)
    return subprocess.run(command, input=input_data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, cwd=ROOT)
