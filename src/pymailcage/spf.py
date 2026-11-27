"""Offline RFC 7208 SPF TXT record policy linting."""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Dict, List, NamedTuple, Optional, Tuple

from ._unicode import coerce_text, scan_unicode_safety, utf8_length
from .errors import (
    INVALID_INPUT,
    INVALID_UTF8,
    SPF_ALL_NEUTRAL,
    SPF_ALL_PASS,
    SPF_ALL_SOFTFAIL,
    SPF_BROAD_CIDR,
    SPF_DEPRECATED_PTR,
    SPF_DOMAIN_INVALID,
    SPF_DUPLICATE_MECHANISM,
    SPF_IP_INVALID,
    SPF_LOOKUP_LIMIT,
    SPF_MACRO_PRESENT,
    SPF_MECHANISM_INVALID,
    SPF_MODIFIER_INVALID,
    SPF_NO_ALL_OR_REDIRECT,
    SPF_RECORD_INVALID,
    SPF_REDIRECT_WITH_ALL,
    SPF_UNKNOWN_MODIFIER,
    SPF_UNREACHABLE_AFTER_ALL,
    SPF_VERSION_INVALID,
)
from .policy import normalize_policy
from .types import AuditReport, Finding, finalize_report, make_finding

_ASCII_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_MECHANISMS = ("include", "exists", "ip4", "ip6", "ptr", "mx", "a", "all")
_LOOKUP_MECHANISMS = frozenset(("include", "a", "mx", "ptr", "exists"))
_QUALIFIERS = frozenset(("+", "-", "~", "?"))


class _Mechanism(NamedTuple):
    kind: str
    qualifier: str
    argument: str
    raw: str
    index: int
    had_colon: bool


def _split_unbraced(text: str, delimiter: str) -> List[str]:
    parts: List[str] = []
    current: List[str] = []
    depth = 0
    index = 0
    while index < len(text):
        char = text[index]
        if char == "%" and index + 1 < len(text) and text[index + 1] == "{":
            depth += 1
            current.append(char)
            current.append(text[index + 1])
            index += 2
            continue
        if char == "}" and depth:
            depth -= 1
            current.append(char)
            index += 1
            continue
        if char == delimiter and depth == 0:
            parts.append("".join(current))
            current = []
        else:
            current.append(char)
        index += 1
    parts.append("".join(current))
    return parts


def _validate_macro_syntax(spec: str) -> bool:
    index = 0
    has_macro = False
    while index < len(spec):
        if spec[index] != "%":
            index += 1
            continue
        has_macro = True
        if index + 1 >= len(spec):
            return False
        marker = spec[index + 1]
        if marker in ("%", "_", "-"):
            index += 2
            continue
        if marker != "{":
            return False
        end = spec.find("}", index + 2)
        if end == -1:
            return False
        body = spec[index + 2:end]
        if len(body) == 0 or body[0] not in "sloipvhdrtSLOIPVHDRT":
            return False
        for char in body[1:]:
            if not (char.isdigit() or char in "rR._+-/="):
                return False
        if "%" in body or "{" in body:
            return False
        index = end + 1
    return True if not has_macro else has_macro


def _macro_exterior_characters_valid(spec: str) -> bool:
    index = 0
    while index < len(spec):
        char = spec[index]
        if char == "%" and index + 1 < len(spec):
            marker = spec[index + 1]
            if marker in ("%", "_", "-"):
                index += 2
                continue
            if marker == "{":
                end = spec.find("}", index + 2)
                if end == -1:
                    return False
                index = end + 1
                continue
        if not (char.isascii() and (char.isalnum() or char in ".-_")):
            return False
        index += 1
    return True


def _validate_domain_spec(spec: str, findings: List[Finding], details: Dict[str, Any]) -> bool:
    """Validate a domain-spec shape offline, accounting for SPF macros."""
    if len(spec) == 0 or len(spec) > 253:
        findings.append(make_finding(SPF_DOMAIN_INVALID, "error", "SPF domain specification is empty or too long", details))
        return False
    if any(ord(char) >= 128 or ord(char) < 33 or ord(char) == 127 for char in spec):
        findings.append(make_finding(SPF_DOMAIN_INVALID, "error", "SPF domain specification must be printable ASCII", details))
        return False
    has_macro = "%" in spec
    if has_macro:
        if not _validate_macro_syntax(spec):
            findings.append(make_finding(SPF_DOMAIN_INVALID, "error", "SPF macro syntax is malformed", details))
            return False
        if not _macro_exterior_characters_valid(spec):
            findings.append(make_finding(SPF_DOMAIN_INVALID, "error", "SPF domain specification contains invalid literal characters outside macros", details))
            return False
        findings.append(make_finding(SPF_MACRO_PRESENT, "info", "SPF domain specification contains macros that cannot be expanded offline", details))
        return True
    candidate = spec[:-1] if spec.endswith(".") else spec
    labels = candidate.split(".")
    if not candidate or any(not label or not _ASCII_LABEL_RE.match(label) for label in labels):
        findings.append(make_finding(SPF_DOMAIN_INVALID, "error", "SPF domain specification is not a valid host domain", details))
        return False
    return True


def _parse_prefix(value: str) -> Optional[int]:
    if not value or not value.isdigit() or len(value) > 3:
        return None
    try:
        return int(value, 10)
    except ValueError:
        return None


def _audit_cidr_parts(parts: List[str], mechanism: str, findings: List[Finding], details: Dict[str, Any]) -> None:
    values: List[Optional[str]]
    if len(parts) == 1:
        values = [parts[0], None]
    elif len(parts) == 2 and parts[0] == "":
        values = [None, parts[1]]
    elif len(parts) == 3 and parts[1] == "":
        values = [parts[0], parts[2]]
    else:
        findings.append(make_finding(SPF_MECHANISM_INVALID, "error", mechanism + " mechanism has malformed CIDR length syntax", details))
        return
    limits = (32, 128)
    for family, text in enumerate(values):
        if text is None or text == "":
            continue
        prefix = _parse_prefix(text)
        if prefix is None or prefix > limits[family]:
            findings.append(make_finding(SPF_MECHANISM_INVALID, "error", mechanism + " mechanism has an invalid CIDR length", dict(details, value=text)))
        elif prefix <= 8:
            findings.append(make_finding(SPF_BROAD_CIDR, "error", "SPF CIDR range is broader than or equal to a /8", dict(details, value="/" + text)))


def _parse_mechanism(term: str, index: int, findings: List[Finding]) -> Optional[_Mechanism]:
    details = {"mechanism": term, "index": index}
    if len(term) == 0:
        findings.append(make_finding(SPF_MECHANISM_INVALID, "error", "SPF mechanism is empty", details))
        return None
    qualifier = "+"
    body = term
    if term[0] in _QUALIFIERS:
        qualifier = term[0]
        body = term[1:]
    lower = body.lower()
    kind = None
    argument = ""
    had_colon = False
    for candidate in _MECHANISMS:
        if lower == candidate:
            kind = candidate
            argument = ""
            break
        if lower.startswith(candidate + ":"):
            kind = candidate
            argument = body[len(candidate) + 1:]
            had_colon = True
            break
        if candidate in ("a", "mx") and lower.startswith(candidate + "/"):
            kind = candidate
            argument = body[len(candidate):]
            break
    if kind is None:
        findings.append(make_finding(SPF_MECHANISM_INVALID, "error", "SPF term is not a recognized mechanism", details))
        return None
    if kind in ("include", "exists", "ip4", "ip6") and not argument:
        findings.append(make_finding(SPF_MECHANISM_INVALID, "error", kind + " mechanism requires an argument", details))
    if had_colon and kind in ("a", "mx", "ptr") and (not argument or argument.startswith("/")):
        findings.append(make_finding(SPF_MECHANISM_INVALID, "error", kind + " mechanism has an empty domain argument", details))
    if kind == "all" and argument:
        findings.append(make_finding(SPF_MECHANISM_INVALID, "error", "all mechanism does not accept an argument", details))
    return _Mechanism(kind, qualifier, argument, term, index, had_colon)


def _audit_ip_mechanism(mechanism: _Mechanism, findings: List[Finding]) -> None:
    details = {"mechanism": mechanism.raw, "index": mechanism.index}
    parts = mechanism.argument.split("/")
    if len(parts) > 2 or not parts[0]:
        findings.append(make_finding(SPF_IP_INVALID, "error", mechanism.kind + " mechanism has malformed IP syntax", details))
        return
    address_text = parts[0]
    try:
        if mechanism.kind == "ip4":
            address = ipaddress.IPv4Address(address_text)
            maximum = 32
        else:
            address = ipaddress.IPv6Address(address_text)
            maximum = 128
    except (ipaddress.AddressValueError, ValueError):
        findings.append(make_finding(SPF_IP_INVALID, "error", mechanism.kind + " mechanism contains an invalid IP address", details))
        return
    del address
    if len(parts) == 2:
        prefix = _parse_prefix(parts[1])
        if prefix is None or prefix > maximum:
            findings.append(make_finding(SPF_IP_INVALID, "error", mechanism.kind + " mechanism contains an invalid prefix length", dict(details, value=parts[1])))
        elif prefix <= 8:
            findings.append(make_finding(SPF_BROAD_CIDR, "error", "SPF CIDR range is broader than or equal to a /8", dict(details, value="/" + parts[1])))


def audit_spf_record(record: Any, *, policy: Optional[Any] = None) -> AuditReport:
    """Audit one SPF TXT record offline, without any DNS resolution."""
    opts = normalize_policy(policy)
    findings: List[Finding] = []
    coercion = coerce_text(record, opts.max_record_length)
    if coercion.text is None:
        code = INVALID_UTF8 if coercion.invalid_utf8 else INVALID_INPUT
        findings.append(make_finding(code, "error", "SPF record must be valid UTF-8 text", {"actual": coercion.actual_type}))
        return finalize_report("spf-record", findings, opts)
    text = coercion.text
    if coercion.truncated:
        findings.append(make_finding(SPF_RECORD_INVALID, "error", "SPF record exceeds the configured byte limit", {"limit": opts.max_record_length, "actual": coercion.byte_length}))
    scan_unicode_safety(text, "spf-record", findings, {})
    if any(ord(char) >= 128 for char in text):
        findings.append(make_finding(SPF_RECORD_INVALID, "error", "SPF record must be ASCII"))

    stripped = text.strip(" ")
    terms = [part for part in re.split(r" +", stripped) if part != ""] if stripped else []
    if len(terms) > opts.max_record_terms:
        findings.append(make_finding(SPF_RECORD_INVALID, "error", "SPF record exceeds the configured term limit", {"limit": opts.max_record_terms, "actual": len(terms)}))
        terms = terms[:opts.max_record_terms]
    if not terms:
        findings.append(make_finding(SPF_VERSION_INVALID, "error", "SPF record is empty"))
        return finalize_report("spf-record", findings, opts, stats={"terms": 0, "dns_lookups": 0})
    if terms[0] != "v=spf1":
        findings.append(make_finding(SPF_VERSION_INVALID, "error", "SPF record must start with the exact v=spf1 version term", {"index": 0}))
    body_terms = terms[1:] if terms and terms[0].lower() == "v=spf1" else terms

    lookup_count = 0
    mechanism_count = 0
    redirect_count = 0
    exp_count = 0
    has_all = False
    all_index = -1
    all_qualifier = ""
    redirect_seen = False
    redirect_index = -1
    exact_terms = set()
    modifier_after_all = False

    for relative_index, term in enumerate(body_terms):
        index = relative_index + 1
        details = {"index": index, "value": term}
        if term.lower() == "v=spf1":
            findings.append(make_finding(SPF_VERSION_INVALID, "error", "SPF version term appears more than once", details))
            continue
        lower_term = term.lower()
        starts_mechanism = any(
            lower_term == candidate or lower_term.startswith(candidate + ":") or (candidate in ("a", "mx") and lower_term.startswith(candidate + "/"))
            for candidate in _MECHANISMS
        )
        if "=" in term and not term.startswith(("+", "-", "~", "?")) and not starts_mechanism:
            name, value = term.split("=", 1)
            lower_name = name.lower()
            if lower_name in ("redirect", "exp"):
                if lower_name == "redirect":
                    redirect_count += 1
                    if redirect_seen:
                        findings.append(make_finding(SPF_MODIFIER_INVALID, "error", "SPF redirect modifier appears more than once", details))
                    redirect_seen = True
                    redirect_index = index
                    lookup_count += 1
                else:
                    exp_count += 1
                    if exp_count > 1:
                        findings.append(make_finding(SPF_MODIFIER_INVALID, "error", "SPF exp modifier appears more than once", details))
                if has_all:
                    modifier_after_all = True
                _validate_domain_spec(value, findings, {"index": index})
            else:
                findings.append(make_finding(SPF_UNKNOWN_MODIFIER, "warning", "SPF record contains an unknown modifier", details))
            continue

        mechanism = _parse_mechanism(term, index, findings)
        if mechanism is None:
            continue
        mechanism_count += 1
        if mechanism.raw.lower() in exact_terms:
            findings.append(make_finding(SPF_DUPLICATE_MECHANISM, "warning", "SPF mechanism is duplicated", {"mechanism": mechanism.raw, "index": index}))
        exact_terms.add(mechanism.raw.lower())
        if has_all:
            findings.append(make_finding(SPF_UNREACHABLE_AFTER_ALL, "warning", "SPF term is unreachable after an all mechanism", {"mechanism": mechanism.raw, "index": index, "position": all_index}))
        if mechanism.kind in _LOOKUP_MECHANISMS:
            lookup_count += 1
        if mechanism.kind in ("include", "exists"):
            _validate_domain_spec(mechanism.argument, findings, {"mechanism": mechanism.raw, "index": index})
        elif mechanism.kind == "ptr" and mechanism.argument:
            _validate_domain_spec(mechanism.argument, findings, {"mechanism": mechanism.raw, "index": index})
        elif mechanism.kind in ("a", "mx"):
            parts = _split_unbraced(mechanism.argument, "/")
            domain_part = parts[0]
            if domain_part.startswith(":"):
                domain_part = domain_part[1:]
            if domain_part:
                _validate_domain_spec(domain_part, findings, {"mechanism": mechanism.raw, "index": index})
            elif mechanism.argument.startswith(":"):
                findings.append(make_finding(SPF_MECHANISM_INVALID, "error", mechanism.kind + " mechanism has an empty domain argument", {"mechanism": mechanism.raw, "index": index}))
            cidr_source = mechanism.argument
            slash_parts = _split_unbraced(cidr_source, "/")
            if len(slash_parts) > 1:
                cidr_parts = slash_parts[1:]
                _audit_cidr_parts(cidr_parts, mechanism.kind, findings, {"mechanism": mechanism.raw, "index": index})
        elif mechanism.kind in ("ip4", "ip6"):
            _audit_ip_mechanism(mechanism, findings)
        if mechanism.kind == "ptr":
            findings.append(make_finding(SPF_DEPRECATED_PTR, "warning", "SPF ptr mechanism is deprecated by RFC 7208", {"mechanism": mechanism.raw, "index": index}))
        if mechanism.kind == "all":
            if has_all:
                findings.append(make_finding(SPF_DUPLICATE_MECHANISM, "warning", "SPF all mechanism appears more than once", {"mechanism": mechanism.raw, "index": index}))
            has_all = True
            if all_index == -1:
                all_index = index
                all_qualifier = mechanism.qualifier
            if mechanism.qualifier == "+":
                findings.append(make_finding(SPF_ALL_PASS, "critical", "SPF +all authorizes every sender", {"mechanism": mechanism.raw, "index": index}))
            elif mechanism.qualifier == "?":
                findings.append(make_finding(SPF_ALL_NEUTRAL, "error", "SPF ?all provides no sender rejection policy", {"mechanism": mechanism.raw, "index": index}))
            elif mechanism.qualifier == "~":
                findings.append(make_finding(SPF_ALL_SOFTFAIL, "warning", "SPF softfail all is a transitional weak policy", {"mechanism": mechanism.raw, "index": index}))

    if not has_all and not redirect_seen:
        findings.append(make_finding(SPF_NO_ALL_OR_REDIRECT, "warning", "SPF record has no all mechanism or redirect modifier"))
    if has_all and redirect_seen:
        findings.append(make_finding(SPF_REDIRECT_WITH_ALL, "warning", "SPF redirect is shadowed by an all mechanism", {"position": all_index, "index": redirect_index}))
    if modifier_after_all:
        findings.append(make_finding(SPF_UNREACHABLE_AFTER_ALL, "warning", "SPF modifier appears after an all mechanism", {"position": all_index}))
    if lookup_count > opts.spf_max_lookups:
        findings.append(make_finding(SPF_LOOKUP_LIMIT, "error", "SPF record exceeds the RFC 7208 DNS lookup limit", {"limit": opts.spf_max_lookups, "actual": lookup_count}))

    stats = {
        "terms": len(terms),
        "mechanisms": mechanism_count,
        "dns_lookups": lookup_count,
        "has_all": has_all,
        "all_qualifier": all_qualifier,
        "redirect": redirect_seen,
        "exp_modifiers": exp_count,
        "bytes": utf8_length(text),
    }
    return finalize_report("spf-record", findings, opts, stats=stats)
