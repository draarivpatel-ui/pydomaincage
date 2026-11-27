"""Command line interface for pydomaincage."""
from __future__ import annotations

import argparse
import json
import sys
from typing import Any, Optional, Sequence

from . import PYDOMAINCAGE_VERSION
from .domain import normalize_domain, parse_domain, validate_sni_hostname
from .errors import ERROR_CODES as ERROR
from .errors import DomainCageError
from .host_header import audit_host_header
from .policy import POLICY_PRESET_NAMES, resolve_policy
from .terminal import neutralize_tree, terminal_safe
from .threat import assess_threat
from .wildcard import match_tls_wildcard

_STDIN_LIMIT = 4096


class _UsageError(Exception):
    pass


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise _UsageError(message)


def _stderr(value: str) -> None:
    sys.stderr.write(terminal_safe(value) + "\n")


def _stdout(value: str) -> None:
    sys.stdout.write(terminal_safe(value) + "\n")


def _json_print(payload: Any) -> None:
    sys.stdout.write(json.dumps(neutralize_tree(payload), ensure_ascii=True, sort_keys=True, separators=(",", ":")) + "\n")


def _read_stdin() -> bytes:
    if sys.stdin.isatty():
        raise _UsageError("standard input is a terminal; pass a value or pipe one input item")
    data = sys.stdin.buffer.read(_STDIN_LIMIT + 1)
    if len(data) > _STDIN_LIMIT:
        raise DomainCageError(ERROR["INPUT_TOO_LARGE"], "standard input exceeds the bounded read cap", details={"limit": _STDIN_LIMIT})
    if data.endswith(b"\n"):
        data = data[:-1]
    return data


def _input_value(args: Any) -> Any:
    value = getattr(args, "value", "-")
    if value == "-":
        return _read_stdin()
    return value


def _build_parser() -> argparse.ArgumentParser:
    parser = _Parser(prog="pydomaincage", description="Strict zero-dependency hostname, IDNA, homograph, wildcard, and Host header firewall.")
    parser.add_argument("--version", action="store_true", help="print the pydomaincage version")
    subparsers = parser.add_subparsers(dest="command", parser_class=_Parser)

    def single(name: str, help_text: str) -> None:
        sub = subparsers.add_parser(name, help=help_text)
        sub.add_argument("value", nargs="?", default="-", help="input value, or - or omission for bounded standard input")
        sub.add_argument("--policy", default="strict", choices=POLICY_PRESET_NAMES, help="named validation policy")
        sub.add_argument("--json", action="store_true", help="emit machine-readable JSON")

    single("audit", "audit a hostname or domain")
    single("normalize", "print canonical ASCII normalization")
    single("check-host", "audit an HTTP Host header or authority value")
    single("check-sni", "validate a TLS SNI hostname")

    wildcard = subparsers.add_parser("match-wildcard", help="match a strict TLS wildcard against a hostname")
    wildcard.add_argument("pattern", help="wildcard pattern such as star dot example dot com")
    wildcard.add_argument("hostname", help="hostname to match")
    wildcard.add_argument("--policy", default="strict", choices=POLICY_PRESET_NAMES, help="named validation policy")
    wildcard.add_argument("--json", action="store_true", help="emit machine-readable JSON")

    confusable = subparsers.add_parser("check-confusable", help="assess a candidate against protected domains")
    confusable.add_argument("candidate", help="candidate domain")
    confusable.add_argument("protected", nargs="+", help="protected domain or domains")
    confusable.add_argument("--policy", default="tenant", choices=POLICY_PRESET_NAMES, help="named validation policy")
    confusable.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    return parser


def _print_findings(findings: Any) -> None:
    for finding in findings:
        location = "" if finding.offset is None else " at " + str(finding.offset)
        _stdout(finding.severity + " " + finding.code + location + " " + finding.message)


def _audit_command(args: Any) -> int:
    result = parse_domain(_input_value(args), args.policy)
    if args.json:
        _json_print(result.to_dict())
    else:
        _stdout("ok=" + ("true" if result.ok else "false"))
        if result.ascii is not None:
            _stdout("ascii=" + result.ascii)
        if result.unicode is not None:
            _stdout("unicode=" + result.unicode)
        _print_findings(result.findings)
    return 0 if result.ok else 1


def _normalize_command(args: Any) -> int:
    normalized = normalize_domain(_input_value(args), args.policy)
    if args.json:
        _json_print({"ok": True, "ascii": normalized})
    else:
        _stdout(normalized)
    return 0


def _host_command(args: Any) -> int:
    result = audit_host_header(_input_value(args), args.policy)
    if args.json:
        _json_print(result.to_dict())
    else:
        _stdout("ok=" + ("true" if result.ok else "false"))
        if result.normalized_host is not None:
            _stdout("host=" + result.normalized_host)
        if result.port is not None:
            _stdout("port=" + str(result.port))
        _print_findings(result.findings)
    return 0 if result.ok else 1


def _sni_command(args: Any) -> int:
    normalized = validate_sni_hostname(_input_value(args), args.policy)
    if args.json:
        _json_print({"ok": True, "sni": normalized})
    else:
        _stdout(normalized)
    return 0


def _wildcard_command(args: Any) -> int:
    matched = match_tls_wildcard(args.pattern, args.hostname, args.policy)
    payload = {"match": matched, "pattern": args.pattern, "hostname": args.hostname}
    if args.json:
        _json_print(payload)
    else:
        _stdout("match=" + ("true" if matched else "false"))
    return 0 if matched else 1


def _confusable_command(args: Any) -> int:
    policy = resolve_policy(args.policy)
    assessment = assess_threat(args.candidate, args.protected, max_edit_distance=policy.max_edit_distance)
    if args.json:
        _json_print(assessment.to_dict())
    else:
        _stdout("suspicious=" + ("true" if assessment.suspicious else "false"))
        for match in assessment.matches:
            _stdout(match.kind + " protected=" + match.protected + " " + match.detail)
    return 1 if assessment.suspicious else 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except _UsageError as error:
        _stderr("usage error: " + str(error))
        return 2
    if args.version:
        _stdout(PYDOMAINCAGE_VERSION)
        return 0
    if not args.command:
        _stderr("usage error: a command is required")
        return 2

    try:
        if args.command == "audit":
            return _audit_command(args)
        if args.command == "normalize":
            return _normalize_command(args)
        if args.command == "check-host":
            return _host_command(args)
        if args.command == "check-sni":
            return _sni_command(args)
        if args.command == "match-wildcard":
            return _wildcard_command(args)
        if args.command == "check-confusable":
            return _confusable_command(args)
        _stderr("usage error: unknown command")
        return 2
    except _UsageError as error:
        _stderr("usage error: " + str(error))
        return 2
    except DomainCageError as error:
        prefix = error.code + ": " + error.detail
        _stderr(prefix)
        if error.code == ERROR["INVALID_POLICY"]:
            return 2
        return 1
    except UnicodeDecodeError as error:
        _stderr(ERROR["INVALID_UTF8"] + ": input is not valid UTF-8")
        return 1
    except BrokenPipeError:
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
