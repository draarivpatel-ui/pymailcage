"""Strict email address parsing, normalization, and spoof detection."""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from typing import Any, Iterator, List, Mapping, NamedTuple, Optional, Set, Tuple

from ._unicode import coerce_text, scan_unicode_safety, utf8_length
from .errors import (
    ADDRESS_INPUT_TOO_LONG,
    ADDRESS_SYNTAX,
    ADDRESS_TOO_LONG,
    COMMENT_FORBIDDEN,
    CONFUSABLE_SCRIPT_DOMAIN,
    DISPLAY_NAME_CONTAINS_ADDRESS,
    DISPLAY_NAME_INVALID,
    DISPLAY_NAME_SPOOFING,
    DOMAIN_DOT_SYNTAX,
    DOMAIN_LABEL_SYNTAX,
    DOMAIN_LABEL_TOO_LONG,
    DOMAIN_TOO_LONG,
    EMPTY_DOMAIN,
    EMPTY_LOCAL_PART,
    INTERNATIONALIZED_DOMAIN,
    INTERNATIONALIZED_LOCAL_PART,
    INVALID_INPUT,
    INVALID_UTF8,
    IP_LITERAL_DOMAIN,
    LOCAL_PART_DOT_SYNTAX,
    LOCAL_PART_SYNTAX,
    LOCAL_PART_TOO_LONG,
    MIXED_SCRIPT_DOMAIN,
    MULTIPLE_ANGLE_ADDRESSES,
    NUMERIC_IP_DOMAIN,
    PUNYCODE_DOMAIN,
    QUOTED_LOCAL_PART,
    SOURCE_ROUTE_FORBIDDEN,
    MailCageError,
)
from .headers import scan_encoded_words, validate_encoded_word_token
from .policy import normalize_policy
from .types import AuditReport, Finding, finalize_report, make_finding

_ATOM_TEXT_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+$")
_ASCII_LABEL_RE = re.compile(r"^[A-Za-z0-9-]+$")
_DISPLAY_SPECIALS_RE = re.compile(r"[()<>@,;:\\\"\[\]]")
_DISPLAY_LOCAL_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$%&'*+-/=?^_`{|}~.")
_CONFUSABLE_SCRIPTS = frozenset(("Cyrillic", "Greek", "Armenian", "Cherokee"))


class DomainInfo(NamedTuple):
    ascii: str
    unicode: str
    labels: Tuple[str, ...]
    ascii_labels: Tuple[str, ...]
    unicode_labels: Tuple[str, ...]
    scripts: Tuple[str, ...]
    mixed_script_labels: Tuple[int, ...]
    has_unicode: bool
    has_punycode: bool
    has_confusable: bool


class ParsedAddress(NamedTuple):
    input: str
    address: str
    local_part: str
    domain: str
    ascii_domain: str
    unicode_domain: str
    normalized: str
    canonical: str
    display_name: Optional[str]
    angle_brackets: bool
    homograph: bool
    scripts: Tuple[str, ...]
    findings: Tuple[Any, ...]


def _script_of_char(char: str) -> str:
    code = ord(char)
    if code < 128:
        if (65 <= code <= 90) or (97 <= code <= 122):
            return "Latin"
        return "Common"
    category = unicodedata.category(char)
    if category in ("Mn", "Mc", "Me"):
        return "Inherited"
    if not category.startswith("L") and not category.startswith("N"):
        return "Common"
    try:
        name = unicodedata.name(char).upper()
    except ValueError:
        return "Other"
    script_names = (
        "LATIN",
        "CYRILLIC",
        "GREEK",
        "ARMENIAN",
        "HEBREW",
        "ARABIC",
        "DEVANAGARI",
        "HIRAGANA",
        "KATAKANA",
        "HANGUL",
        "THAI",
        "CHEROKEE",
    )
    for script in script_names:
        if script in name:
            return script.title() if script != "LATIN" else "Latin"
    if name.startswith("CJK UNIFIED") or name.startswith("CJK COMPATIBILITY") or " IDEOGRAPH" in name:
        return "Han"
    return "Other"


def _unicode_label_characters_valid(label: str) -> bool:
    for char in label:
        code = ord(char)
        if code < 128:
            if char.isascii() and (char.isalnum() or char == "-"):
                continue
            return False
        category = unicodedata.category(char)
        if not (category.startswith("L") or category.startswith("M") or category.startswith("N")):
            return False
    return True


def _punycode_encode_label(label: str) -> Optional[str]:
    try:
        return label.encode("punycode", "strict").decode("ascii", "strict")
    except (UnicodeError, ValueError):
        return None


def _punycode_decode_label(body: str) -> Optional[str]:
    if not body or not re.match(r"^[A-Za-z0-9-]+$", body):
        return None
    try:
        decoded = body.encode("ascii", "strict").decode("punycode", "strict")
        encoded = decoded.encode("punycode", "strict").decode("ascii", "strict")
    except (UnicodeError, ValueError):
        return None
    if encoded.lower() != body.lower():
        return None
    return decoded


def _policy_finding(findings: List[Finding], enabled: bool, code: str, error_severity: str, warning_severity: str, message: str, details: Mapping[str, Any]) -> None:
    findings.append(make_finding(code, error_severity if enabled else warning_severity, message, details))


def _inspect_domain_name(domain: str, findings: List[Finding], opts: Any, details: Mapping[str, Any]) -> Optional[DomainInfo]:
    if len(domain) == 0:
        findings.append(make_finding(EMPTY_DOMAIN, "error", "domain is empty", details))
        return None
    if domain.startswith("[") or domain.endswith("]"):
        findings.append(make_finding(IP_LITERAL_DOMAIN, "error", "IP-literal domains are forbidden in the strict safe subset", details))
        return None
    try:
        ipaddress.ip_address(domain)
    except ValueError:
        pass
    else:
        findings.append(make_finding(NUMERIC_IP_DOMAIN, "error", "numeric IP domains are forbidden without being host names", details))
    if utf8_length(domain) > 253:
        findings.append(make_finding(DOMAIN_TOO_LONG, "error", "domain exceeds 253 octets", dict(details, limit=253, actual=utf8_length(domain))))
    if domain.startswith(".") or domain.endswith(".") or ".." in domain:
        findings.append(make_finding(DOMAIN_DOT_SYNTAX, "error", "domain has a leading, trailing, or consecutive dot", details))

    labels = domain.split(".")
    ascii_labels: List[str] = []
    unicode_labels: List[str] = []
    all_scripts: Set[str] = set()
    mixed_script_labels: List[int] = []
    has_unicode = False
    has_punycode = False
    has_confusable = False

    for label_index, label in enumerate(labels):
        label_details = dict(details, label=label_index)
        if label == "":
            continue
        if utf8_length(label) > 63:
            findings.append(make_finding(DOMAIN_LABEL_TOO_LONG, "error", "domain label exceeds 63 octets", dict(label_details, limit=63, actual=utf8_length(label))))
        ascii_label = label.lower()
        unicode_label = label
        is_ascii = all(ord(char) < 128 for char in label)
        if is_ascii:
            if not _ASCII_LABEL_RE.match(label) or label.startswith("-") or label.endswith("-"):
                findings.append(make_finding(DOMAIN_LABEL_SYNTAX, "error", "ASCII domain label must use letters, digits, and interior hyphens only", label_details))
            if label.lower().startswith("xn--"):
                has_punycode = True
                decoded = _punycode_decode_label(label[4:].lower())
                if decoded is None or len(decoded) == 0:
                    findings.append(make_finding(DOMAIN_LABEL_SYNTAX, "error", "punycode domain label does not decode canonically", label_details))
                else:
                    unicode_label = unicodedata.normalize("NFC", decoded)
                    if unicode_label != decoded:
                        findings.append(make_finding(DOMAIN_LABEL_SYNTAX, "error", "decoded punycode label is not in NFC canonical form", label_details))
                    if any(ord(char) >= 128 for char in unicode_label):
                        has_unicode = True
                    else:
                        findings.append(make_finding(DOMAIN_LABEL_SYNTAX, "error", "punycode domain label decodes to ASCII-only text", label_details))
                    if not _unicode_label_characters_valid(unicode_label):
                        findings.append(make_finding(DOMAIN_LABEL_SYNTAX, "error", "decoded punycode label contains characters outside letters, marks, numbers, and interior hyphens", label_details))
                    if unicode_label.startswith("-") or unicode_label.endswith("-"):
                        findings.append(make_finding(DOMAIN_LABEL_SYNTAX, "error", "decoded punycode label starts or ends with a hyphen", label_details))
                _policy_finding(
                    findings,
                    not opts.allow_punycode,
                    PUNYCODE_DOMAIN,
                    "error",
                    "warning",
                    "domain contains a punycode label",
                    label_details,
                )
        else:
            has_unicode = True
            normalized_label = unicodedata.normalize("NFC", label.lower())
            unicode_label = normalized_label
            if not _unicode_label_characters_valid(normalized_label):
                findings.append(make_finding(DOMAIN_LABEL_SYNTAX, "error", "Unicode domain label contains characters outside letters, marks, numbers, and interior hyphens", label_details))
            if normalized_label.startswith("-") or normalized_label.endswith("-"):
                findings.append(make_finding(DOMAIN_LABEL_SYNTAX, "error", "Unicode domain label starts or ends with a hyphen", label_details))
            encoded_body = _punycode_encode_label(normalized_label)
            if encoded_body is None or len(encoded_body) == 0:
                findings.append(make_finding(DOMAIN_LABEL_SYNTAX, "error", "Unicode domain label cannot be represented as punycode", label_details))
                ascii_label = normalized_label.lower()
            else:
                ascii_label = "xn--" + encoded_body
                if len(ascii_label) > 63:
                    findings.append(make_finding(DOMAIN_LABEL_TOO_LONG, "error", "punycode domain label exceeds 63 octets", dict(label_details, limit=63, actual=len(ascii_label))))
            _policy_finding(
                findings,
                not opts.allow_unicode_domain,
                INTERNATIONALIZED_DOMAIN,
                "error",
                "warning",
                "domain contains a non-ASCII Unicode label",
                label_details,
            )

        label_scripts: Set[str] = set()
        for char in unicode_label:
            script = _script_of_char(char)
            if script not in ("Common", "Inherited"):
                label_scripts.add(script)
                all_scripts.add(script)
            if script in _CONFUSABLE_SCRIPTS:
                has_confusable = True
        if len(label_scripts) > 1:
            mixed_script_labels.append(label_index)
        ascii_labels.append(ascii_label.lower())
        unicode_labels.append(unicode_label)

    if mixed_script_labels:
        _policy_finding(
            findings,
            opts.reject_mixed_script,
            MIXED_SCRIPT_DOMAIN,
            "error",
            "warning",
            "domain label mixes characters from multiple scripts",
            dict(details, label=mixed_script_labels[0]),
        )
    if has_confusable:
        _policy_finding(
            findings,
            opts.reject_confusable_script,
            CONFUSABLE_SCRIPT_DOMAIN,
            "error",
            "warning",
            "domain contains a script with common Latin lookalike characters",
            details,
        )

    ascii_domain = ".".join(ascii_labels)
    normalized_domain_bytes = utf8_length(ascii_domain)
    if normalized_domain_bytes > 253:
        findings.append(make_finding(DOMAIN_TOO_LONG, "error", "normalized domain exceeds 253 octets", dict(details, limit=253, actual=normalized_domain_bytes)))
    return DomainInfo(
        ascii=ascii_domain,
        unicode=".".join(unicode_labels),
        labels=tuple(labels),
        ascii_labels=tuple(ascii_labels),
        unicode_labels=tuple(unicode_labels),
        scripts=tuple(sorted(all_scripts)),
        mixed_script_labels=tuple(mixed_script_labels),
        has_unicode=has_unicode,
        has_punycode=has_punycode,
        has_confusable=has_confusable,
    )


def _decode_display_encoded_words(value: str) -> str:
    output: List[str] = []
    cursor = 0
    previous_valid_word = False
    while cursor < len(value):
        start = value.find("=?", cursor)
        if start == -1:
            output.append(value[cursor:])
            break
        end = value.find("?=", start + 2)
        if end == -1:
            output.append(value[cursor:])
            break
        token = value[start:end + 2]
        result = validate_encoded_word_token(token)
        gap = value[cursor:start]
        if previous_valid_word and result.ok and gap and all(char in (" ", "\t") for char in gap):
            gap = ""
        output.append(gap)
        output.append(result.decoded if result.ok else token)
        previous_valid_word = result.ok
        cursor = end + 2
    return "".join(output)


def _candidate_local_character(char: str) -> bool:
    if ord(char) < 128:
        return char in _DISPLAY_LOCAL_CHARS
    return unicodedata.category(char)[0] in ("L", "M", "N")


def _candidate_domain_character(char: str) -> bool:
    if ord(char) < 128:
        return char.isalnum() or char in ("-", ".")
    return unicodedata.category(char)[0] in ("L", "M", "N")


def _iter_display_address_candidates(value: str) -> Iterator[str]:
    """Yield conservative visual address candidates surrounding each at sign."""
    for at_index, char in enumerate(value):
        if char != "@":
            continue
        start = at_index
        while start > 0 and _candidate_local_character(value[start - 1]):
            start -= 1
        end = at_index + 1
        while end < len(value) and _candidate_domain_character(value[end]):
            end += 1
        local = value[start:at_index]
        domain = value[at_index + 1:end].rstrip(".")
        if local and domain and any(character.isalnum() for character in domain):
            yield local + "@" + domain


def _parse_display_name(raw: str, findings: List[Finding], opts: Any, actual_address: str) -> Optional[str]:
    if len(raw) == 0:
        return None
    if not opts.allow_display_name:
        findings.append(make_finding(DISPLAY_NAME_INVALID, "error", "display names are disabled by policy"))
        return None
    if utf8_length(raw) > opts.max_display_name_bytes:
        findings.append(make_finding(DISPLAY_NAME_INVALID, "error", "display name exceeds the configured byte limit", {
            "limit": opts.max_display_name_bytes,
            "actual": utf8_length(raw),
        }))
    scan_encoded_words(raw, findings, {"header": "display-name"})
    display = raw
    if raw.startswith('"'):
        if len(raw) < 2 or not raw.endswith('"'):
            findings.append(make_finding(DISPLAY_NAME_INVALID, "error", "quoted display name is not closed"))
            return None
        inner = raw[1:-1]
        unescaped: List[str] = []
        index = 0
        while index < len(inner):
            char = inner[index]
            if char == "\\":
                if index + 1 >= len(inner) or inner[index + 1] not in ("\\", '"'):
                    findings.append(make_finding(DISPLAY_NAME_INVALID, "error", "quoted display name contains an unsafe escape"))
                    return None
                unescaped.append(inner[index + 1])
                index += 2
            else:
                unescaped.append(char)
                index += 1
        display = "".join(unescaped)
    elif _DISPLAY_SPECIALS_RE.search(raw):
        findings.append(make_finding(DISPLAY_NAME_INVALID, "error", "unquoted display name contains a forbidden RFC special character"))
    if len(display.strip()) == 0:
        findings.append(make_finding(DISPLAY_NAME_INVALID, "error", "display name is empty"))
        return None
    decoded = _decode_display_encoded_words(display)
    seen_candidates: Set[str] = set()
    for candidate in _iter_display_address_candidates(decoded):
        if candidate in seen_candidates:
            continue
        seen_candidates.add(candidate)
        if candidate.lower() != actual_address.lower():
            _policy_finding(
                findings,
                opts.reject_display_name_spoofing,
                DISPLAY_NAME_SPOOFING,
                "error",
                "warning",
                "display name contains an email address different from the angle-bracket address",
                {"value": candidate},
            )
        else:
            findings.append(make_finding(DISPLAY_NAME_CONTAINS_ADDRESS, "info", "display name repeats the actual email address", {"value": candidate}))
    return display


class _AddressCore(NamedTuple):
    address: str
    local_part: str
    domain: str
    ascii_domain: str
    unicode_domain: str
    normalized: str
    canonical: str
    domain_info: DomainInfo


def _inspect_address_core(address: str, findings: List[Finding], opts: Any) -> Optional[_AddressCore]:
    if "(" in address or ")" in address:
        findings.append(make_finding(COMMENT_FORBIDDEN, "error", "RFC 5322 comments are forbidden in the strict safe subset"))
    if "," in address:
        findings.append(make_finding(SOURCE_ROUTE_FORBIDDEN, "error", "source routes and comma-separated mailbox syntax are forbidden"))
    at_count = address.count("@")
    if at_count != 1:
        findings.append(make_finding(ADDRESS_SYNTAX, "error", "address must contain exactly one at sign", {"actual": at_count}))
        return None
    separator = address.index("@")
    local = address[:separator]
    domain = unicodedata.normalize("NFC", address[separator + 1:])
    if len(local) == 0:
        findings.append(make_finding(EMPTY_LOCAL_PART, "error", "local part is empty"))
    if len(domain) == 0:
        findings.append(make_finding(EMPTY_DOMAIN, "error", "domain is empty"))
    if utf8_length(address) > 254:
        findings.append(make_finding(ADDRESS_TOO_LONG, "error", "address exceeds 254 octets", {"limit": 254, "actual": utf8_length(address)}))
    if utf8_length(local) > 64:
        findings.append(make_finding(LOCAL_PART_TOO_LONG, "error", "local part exceeds 64 octets", {"limit": 64, "actual": utf8_length(local)}))
    if '"' in local:
        findings.append(make_finding(QUOTED_LOCAL_PART, "error", "quoted-string local parts are forbidden in the strict safe subset"))
    if any(ord(char) >= 128 for char in local):
        findings.append(make_finding(INTERNATIONALIZED_LOCAL_PART, "error", "non-ASCII local parts are forbidden in the strict safe subset"))
    if local.startswith(".") or local.endswith(".") or ".." in local:
        findings.append(make_finding(LOCAL_PART_DOT_SYNTAX, "error", "local part has a leading, trailing, or consecutive dot"))
    if len(local) > 0:
        for atom in local.split("."):
            if len(atom) > 0 and not _ATOM_TEXT_RE.match(atom):
                findings.append(make_finding(LOCAL_PART_SYNTAX, "error", "local part contains characters outside the strict dot-atom safe subset"))
                break
    domain_info = _inspect_domain_name(domain, findings, opts, {})
    if domain_info is None:
        return None
    normalized = local + "@" + domain_info.ascii
    normalized_bytes = utf8_length(normalized)
    if normalized_bytes > 254:
        findings.append(make_finding(ADDRESS_TOO_LONG, "error", "normalized address exceeds 254 octets after Unicode domain encoding", {"limit": 254, "actual": normalized_bytes}))
    return _AddressCore(
        address=address,
        local_part=local,
        domain=domain,
        ascii_domain=domain_info.ascii,
        unicode_domain=domain_info.unicode,
        normalized=normalized,
        canonical=normalized.lower(),
        domain_info=domain_info,
    )


def inspect_email_address(input_value: Any, *, policy: Optional[Any] = None) -> AuditReport:
    """Validate an email address or display-name expression without throwing."""
    opts = normalize_policy(policy)
    findings: List[Finding] = []
    coercion = coerce_text(input_value, opts.max_address_input_bytes)
    if coercion.text is None:
        code = INVALID_UTF8 if coercion.invalid_utf8 else INVALID_INPUT
        findings.append(make_finding(code, "error", "email address input must be valid UTF-8 text", {"actual": coercion.actual_type}))
        return finalize_report("email-address", findings, opts, normalized=None, parsed=None)
    value = coercion.text
    if coercion.truncated:
        findings.append(make_finding(ADDRESS_INPUT_TOO_LONG, "error", "email input exceeds the configured input byte limit", {
            "limit": opts.max_address_input_bytes,
            "actual": coercion.byte_length,
        }))
    scan_unicode_safety(value, "address", findings, {})
    trimmed = value.strip()
    display_name: Optional[str] = None
    address_text = trimmed
    angle_brackets = False

    less_count = trimmed.count("<")
    greater_count = trimmed.count(">")
    if less_count or greater_count:
        angle_brackets = True
        if less_count != 1 or greater_count != 1:
            findings.append(make_finding(MULTIPLE_ANGLE_ADDRESSES, "error", "input contains missing or repeated angle brackets", {"actual": less_count + greater_count}))
        else:
            open_index = trimmed.index("<")
            close_index = trimmed.index(">")
            if close_index < open_index or close_index != len(trimmed) - 1:
                findings.append(make_finding(ADDRESS_SYNTAX, "error", "angle-bracket address must end after the closing bracket"))
            else:
                raw_display = trimmed[:open_index].strip()
                address_text = trimmed[open_index + 1:close_index]
                if len(address_text) == 0 or address_text != address_text.strip():
                    findings.append(make_finding(ADDRESS_SYNTAX, "error", "angle-bracket address is empty or contains outer whitespace"))
    elif opts.require_angle_brackets:
        findings.append(make_finding(ADDRESS_SYNTAX, "error", "angle brackets are required by policy"))

    # Parse the display name once, after the structural branch above. Keeping
    # this separate avoids duplicate spoof findings when angle syntax is valid.
    display_name = None
    if angle_brackets and less_count == 1 and greater_count == 1:
        open_index = trimmed.index("<")
        close_index = trimmed.index(">")
        if close_index > open_index and close_index == len(trimmed) - 1:
            raw_display = trimmed[:open_index].strip()
            display_name = _parse_display_name(raw_display, findings, opts, address_text.strip())

    core = _inspect_address_core(address_text, findings, opts)
    parsed = None
    normalized = None
    if core is not None:
        parsed = ParsedAddress(
            input=value,
            address=core.address,
            local_part=core.local_part,
            domain=core.domain,
            ascii_domain=core.ascii_domain,
            unicode_domain=core.unicode_domain,
            normalized=core.normalized,
            canonical=core.canonical,
            display_name=display_name,
            angle_brackets=angle_brackets,
            homograph=core.domain_info.has_punycode or core.domain_info.has_unicode or core.domain_info.has_confusable,
            scripts=core.domain_info.scripts,
            findings=(),
        )
        if not any(item.severity in ("critical", "error") for item in findings):
            normalized = core.normalized
    stats = {
        "input_bytes": coercion.byte_length,
        "angle_brackets": angle_brackets,
        "has_display_name": display_name is not None,
    }
    return finalize_report("email-address", findings, opts, stats=stats, normalized=normalized, parsed=parsed)


def validate_email_address(input_value: Any, *, policy: Optional[Any] = None) -> AuditReport:
    """Return an immutable audit report for an email address expression."""
    return inspect_email_address(input_value, policy=policy)


def parse_email_address(input_value: Any, *, policy: Optional[Any] = None) -> ParsedAddress:
    """Parse an address or raise the first security-relevant MailCageError."""
    opts = normalize_policy(policy)
    report = inspect_email_address(input_value, policy=opts)
    failure = None
    for item in report.findings:
        if item.severity in ("critical", "error"):
            failure = item
            break
    if failure is None and opts.strict:
        for item in report.findings:
            if item.severity == "warning":
                failure = item
                break
    if failure is not None:
        raise MailCageError(failure.code, failure.message, failure.details)
    if report.parsed is None:
        raise MailCageError(ADDRESS_SYNTAX, "email address could not be parsed")
    return ParsedAddress(
        input=report.parsed.input,
        address=report.parsed.address,
        local_part=report.parsed.local_part,
        domain=report.parsed.domain,
        ascii_domain=report.parsed.ascii_domain,
        unicode_domain=report.parsed.unicode_domain,
        normalized=report.parsed.normalized,
        canonical=report.parsed.canonical,
        display_name=report.parsed.display_name,
        angle_brackets=report.parsed.angle_brackets,
        homograph=report.parsed.homograph,
        scripts=report.parsed.scripts,
        findings=report.findings,
    )


def normalize_email_address(input_value: Any, *, policy: Optional[Any] = None) -> str:
    """Return the strict normalized address or raise MailCageError."""
    return parse_email_address(input_value, policy=policy).normalized
