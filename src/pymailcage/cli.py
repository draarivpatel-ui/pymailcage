"""Hardened command line interface for pymailcage."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any, List, Mapping, Optional, Sequence, Tuple

from ._unicode import neutralize_text
from .addresses import validate_email_address
from .dkim import audit_dkim_record
from .dmarc import audit_dmarc_record
from .errors import MailCageError
from .headers import audit_headers
from .policy import DEFAULT_POLICY, MailPolicy
from .spf import audit_spf_record
from .types import AuditReport

_EXIT_SAFE = 0
_EXIT_UNSAFE = 1
_EXIT_USAGE = 2


class SafeArgumentParser(argparse.ArgumentParser):
    """ArgumentParser whose error path cannot echo terminal controls."""

    def error(self, message: str) -> None:
        safe_message = neutralize_text(message)
        self.print_usage(sys.stderr)
        sys.stderr.write(neutralize_text(self.prog) + ": error: " + safe_message + "\n")
        raise SystemExit(_EXIT_USAGE)


def _json_ready(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {str(key): _json_ready(item) for key, item in value.items()}
    if isinstance(value, tuple) and hasattr(value, "_fields"):
        return {field: _json_ready(getattr(value, field)) for field in value._fields}
    if isinstance(value, (tuple, list)):
        return [_json_ready(item) for item in value]
    if isinstance(value, bytes):
        return value.hex()
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return neutralize_text(type(value).__name__)


def report_to_dict(report: AuditReport) -> Mapping[str, Any]:
    """Convert an immutable report into deterministic JSON-ready data."""
    findings = []
    for item in report.findings:
        findings.append({
            "code": item.code,
            "severity": item.severity,
            "message": item.message,
            "details": _json_ready(item.details),
        })
    output = {
        "kind": report.kind,
        "valid": report.valid,
        "safe": report.safe,
        "risk": report.risk,
        "score": report.score,
        "code": report.code,
        "normalized": report.normalized,
        "stats": _json_ready(report.stats),
        "findings": findings,
    }
    if report.parsed is not None:
        output["parsed"] = _json_ready(report.parsed)
    return output


def _human_report(report: AuditReport) -> str:
    lines = [
        "safe: " + ("yes" if report.safe else "no"),
        "valid: " + ("yes" if report.valid else "no"),
        "risk: " + report.risk,
        "score: " + str(report.score),
    ]
    if report.normalized is not None:
        lines.append("normalized: " + neutralize_text(report.normalized))
    for item in report.findings:
        detail_text = ""
        if item.details:
            compact = []
            for key in sorted(item.details):
                compact.append(str(key) + "=" + neutralize_text(item.details[key]))
            detail_text = " (" + ", ".join(compact) + ")"
        lines.append("- " + item.code + " [" + item.severity + "] " + neutralize_text(item.message) + detail_text)
    return "\n".join(lines) + "\n"


def _read_stdin_bounded(limit: int) -> Any:
    stream = getattr(sys.stdin, "buffer", None)
    if stream is not None:
        return stream.read(limit + 1)
    return sys.stdin.read(limit + 1)


def _input_or_stdin(value: Optional[str], limit: int) -> Any:
    if value is not None and value != "-":
        return value
    data = _read_stdin_bounded(limit)
    if isinstance(data, bytes):
        return data.strip()
    return data.strip()


def _build_parser() -> SafeArgumentParser:
    parser = SafeArgumentParser(
        prog="pymailcage",
        description="Offline email security validation and authentication policy auditing.",
        allow_abbrev=False,
    )
    parser.add_argument("--json", action="store_true", dest="json_global", help="emit machine-readable JSON")
    parser.add_argument("--strict", action="store_true", dest="strict_global", help="treat warnings as unsafe")
    parser.add_argument("--version", action="store_true", help="print the package version and exit")
    subparsers = parser.add_subparsers(dest="command", parser_class=SafeArgumentParser)

    def add_command(name: str, help_text: str, input_name: str) -> SafeArgumentParser:
        command = subparsers.add_parser(name, help=help_text, allow_abbrev=False)
        command.add_argument(input_name, nargs="?", help="input value, or stdin when omitted or a single hyphen")
        command.add_argument("--json", action="store_true", dest="json_local", help="emit machine-readable JSON")
        command.add_argument("--strict", action="store_true", dest="strict_local", help="treat warnings as unsafe")
        return command

    add_command("check-address", "validate an email address", "address")
    add_command("audit-headers", "audit email headers", "header_block")
    add_command("audit-spf", "audit an SPF TXT record", "record")
    add_command("audit-dmarc", "audit a DMARC TXT record", "record")
    add_command("audit-dkim", "audit a DKIM TXT record", "record")
    return parser


def _emit(report: AuditReport, use_json: bool) -> None:
    if use_json:
        sys.stdout.write(json.dumps(report_to_dict(report), ensure_ascii=True, sort_keys=True, separators=(",", ":")) + "\n")
    else:
        sys.stdout.write(_human_report(report))


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    if getattr(args, "version", False):
        from . import __version__
        sys.stdout.write("pymailcage " + __version__ + "\n")
        return _EXIT_SAFE
    if not getattr(args, "command", None):
        parser.print_usage(sys.stderr)
        sys.stderr.write("pymailcage: error: a subcommand is required\n")
        return _EXIT_USAGE

    strict = bool(getattr(args, "strict_global", False) or getattr(args, "strict_local", False))
    use_json = bool(getattr(args, "json_global", False) or getattr(args, "json_local", False))
    policy = DEFAULT_POLICY.replace(strict=True) if strict else DEFAULT_POLICY

    try:
        if args.command == "check-address":
            value = _input_or_stdin(args.address, policy.max_address_input_bytes)
            report = validate_email_address(value, policy=policy)
        elif args.command == "audit-headers":
            value = _input_or_stdin(args.header_block, policy.max_total_header_bytes)
            report = audit_headers(value, policy=policy)
        elif args.command == "audit-spf":
            value = _input_or_stdin(args.record, policy.max_record_length)
            report = audit_spf_record(value, policy=policy)
        elif args.command == "audit-dmarc":
            value = _input_or_stdin(args.record, policy.max_record_length)
            report = audit_dmarc_record(value, policy=policy)
        elif args.command == "audit-dkim":
            value = _input_or_stdin(args.record, policy.max_record_length)
            report = audit_dkim_record(value, policy=policy)
        else:
            parser.error("unknown subcommand")
            return _EXIT_USAGE
    except MailCageError as exc:
        if use_json:
            sys.stdout.write(json.dumps({"error": _json_ready(exc.to_dict())}, ensure_ascii=True, sort_keys=True) + "\n")
        else:
            sys.stderr.write("pymailcage: error: " + neutralize_text(str(exc)) + "\n")
        return _EXIT_USAGE
    except BrokenPipeError:
        return _EXIT_USAGE

    try:
        _emit(report, use_json)
    except BrokenPipeError:
        return _EXIT_USAGE
    return _EXIT_SAFE if report.safe else _EXIT_UNSAFE


if __name__ == "__main__":
    raise SystemExit(main())
