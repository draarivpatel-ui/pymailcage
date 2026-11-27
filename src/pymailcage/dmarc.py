"""Offline DMARC TXT record policy linting."""

from __future__ import annotations

import re
from typing import Any, Dict, List, NamedTuple, Optional, Tuple

from ._unicode import coerce_text, scan_unicode_safety, utf8_length
from .addresses import validate_email_address
from .errors import (
    DMARC_DUPLICATE_TAG,
    DMARC_PARTIAL_PERCENT,
    DMARC_PERCENT_INVALID,
    DMARC_POLICY_INVALID,
    DMARC_POLICY_MISSING,
    DMARC_POLICY_NONE,
    DMARC_RECORD_INVALID,
    DMARC_RUA_MISSING,
    DMARC_SUBPOLICY_WEAKER,
    DMARC_TAG_INVALID,
    DMARC_TAG_VALUE_INVALID,
    DMARC_UNKNOWN_TAG,
    DMARC_URI_INVALID,
    DMARC_VERSION_INVALID,
    INVALID_INPUT,
    INVALID_UTF8,
)
from .policy import normalize_policy
from .types import AuditReport, Finding, finalize_report, make_finding

_KNOWN_TAGS = frozenset(("v", "p", "sp", "pct", "adkim", "aspf", "rua", "ruf", "fo", "rf", "ri"))
_POLICY_RANK = {"none": 0, "quarantine": 1, "reject": 2}
_SIZE_RE = re.compile(r"^[0-9]+[kKmMgGtT]?$")


class _Tag(NamedTuple):
    name: str
    value: str
    index: int


def _parse_tags(text: str, findings: List[Finding], max_terms: int) -> List[_Tag]:
    segments = text.split(";")
    if len(segments) > max_terms:
        findings.append(make_finding(DMARC_RECORD_INVALID, "error", "DMARC record exceeds the configured tag limit", {"limit": max_terms, "actual": len(segments)}))
        segments = segments[:max_terms]
    tags: List[_Tag] = []
    for index, segment in enumerate(segments):
        stripped = segment.strip(" ")
        if stripped == "":
            if index == len(segments) - 1 and len(segments) > 1:
                continue
            findings.append(make_finding(DMARC_TAG_INVALID, "error", "DMARC record contains an empty tag segment", {"index": index}))
            continue
        if "=" not in stripped:
            findings.append(make_finding(DMARC_TAG_INVALID, "error", "DMARC tag segment does not contain an equals sign", {"index": index}))
            continue
        name, value = stripped.split("=", 1)
        name = name.strip(" ").lower()
        value = value.strip(" ")
        if not re.match(r"^[a-z][a-z0-9]*$", name):
            findings.append(make_finding(DMARC_TAG_INVALID, "error", "DMARC tag name is malformed", {"index": index, "tag": name}))
            continue
        tags.append(_Tag(name, value, index))
    return tags


def _decode_mailto_address(value: str) -> Optional[str]:
    """Decode a restricted ASCII mailto path, rejecting malformed escapes."""
    if "?" in value or "#" in value:
        return None
    output = bytearray()
    index = 0
    while index < len(value):
        char = value[index]
        code = ord(char)
        if char == "%":
            if index + 2 >= len(value) or not re.match(r"^[0-9A-Fa-f]{2}$", value[index + 1:index + 3]):
                return None
            output.append(int(value[index + 1:index + 3], 16))
            index += 3
            continue
        if code > 0x7F:
            return None
        output.append(code)
        index += 1
    try:
        decoded = bytes(output).decode("ascii", "strict")
    except (UnicodeDecodeError, ValueError):
        return None
    if any(ord(char) < 0x20 or ord(char) == 0x7F or char.isspace() for char in decoded):
        return None
    return decoded


def _validate_mailto_uri(uri: str, findings: List[Finding], tag: str, index: int) -> None:
    details = {"tag": tag, "index": index}
    if not uri.lower().startswith("mailto:"):
        findings.append(make_finding(DMARC_URI_INVALID, "error", "DMARC report URI must use the mailto scheme", details))
        return
    rest = uri[7:]
    if rest.count("!") > 1:
        findings.append(make_finding(DMARC_URI_INVALID, "error", "DMARC report URI has more than one size suffix", details))
        return
    if "!" in rest:
        address, size = rest.rsplit("!", 1)
        if not size or not _SIZE_RE.match(size):
            findings.append(make_finding(DMARC_URI_INVALID, "error", "DMARC report URI size suffix is malformed", details))
    else:
        address = rest
    if not address or any(char.isspace() for char in address):
        findings.append(make_finding(DMARC_URI_INVALID, "error", "DMARC report URI address is empty or contains whitespace", details))
        return
    decoded_address = _decode_mailto_address(address)
    if decoded_address is None or not decoded_address:
        findings.append(make_finding(DMARC_URI_INVALID, "error", "DMARC report URI address has malformed percent encoding or hidden control data", details))
        return
    report = validate_email_address(decoded_address)
    if not report.valid:
        findings.append(make_finding(DMARC_URI_INVALID, "error", "DMARC report URI address is not a strict mailbox address", details))


def _validate_uri_list(value: str, findings: List[Finding], tag: str, index: int) -> int:
    if value == "":
        findings.append(make_finding(DMARC_URI_INVALID, "error", "DMARC report URI list is empty", {"tag": tag, "index": index}))
        return 0
    uris = value.split(",")
    count = 0
    for uri in uris:
        stripped = uri.strip(" ")
        if stripped == "":
            findings.append(make_finding(DMARC_URI_INVALID, "error", "DMARC report URI list contains an empty URI", {"tag": tag, "index": index}))
            continue
        _validate_mailto_uri(stripped, findings, tag, index)
        count += 1
    return count


def audit_dmarc_record(record: Any, *, policy: Optional[Any] = None) -> AuditReport:
    """Audit one DMARC TXT record offline, without any DNS resolution."""
    opts = normalize_policy(policy)
    findings: List[Finding] = []
    coercion = coerce_text(record, opts.max_record_length)
    if coercion.text is None:
        code = INVALID_UTF8 if coercion.invalid_utf8 else INVALID_INPUT
        findings.append(make_finding(code, "error", "DMARC record must be valid UTF-8 text", {"actual": coercion.actual_type}))
        return finalize_report("dmarc-record", findings, opts)
    text = coercion.text
    if coercion.truncated:
        findings.append(make_finding(DMARC_RECORD_INVALID, "error", "DMARC record exceeds the configured byte limit", {"limit": opts.max_record_length, "actual": coercion.byte_length}))
    scan_unicode_safety(text, "dmarc-record", findings, {})
    if any(ord(char) >= 128 for char in text):
        findings.append(make_finding(DMARC_RECORD_INVALID, "error", "DMARC record must be ASCII"))

    tags = _parse_tags(text, findings, opts.max_record_terms)
    values: Dict[str, _Tag] = {}
    for tag in tags:
        if tag.name in values:
            findings.append(make_finding(DMARC_DUPLICATE_TAG, "error", "DMARC tag appears more than once", {"tag": tag.name, "index": tag.index}))
            continue
        values[tag.name] = tag
        if tag.name not in _KNOWN_TAGS:
            findings.append(make_finding(DMARC_UNKNOWN_TAG, "warning", "DMARC record contains an unknown tag", {"tag": tag.name, "index": tag.index}))
        if tag.value == "":
            findings.append(make_finding(DMARC_TAG_VALUE_INVALID, "error", "DMARC tag value is empty", {"tag": tag.name, "index": tag.index}))

    first = tags[0] if tags else None
    if first is None or first.name != "v" or first.value != "DMARC1":
        findings.append(make_finding(DMARC_VERSION_INVALID, "error", "DMARC record must start with the exact v=DMARC1 tag", {"index": 0}))

    p_tag = values.get("p")
    policy_value = ""
    if p_tag is None:
        findings.append(make_finding(DMARC_POLICY_MISSING, "error", "DMARC record does not contain the required p tag"))
    else:
        policy_value = p_tag.value.lower()
        if policy_value not in _POLICY_RANK:
            findings.append(make_finding(DMARC_POLICY_INVALID, "error", "DMARC p value must be none, quarantine, or reject", {"tag": "p", "index": p_tag.index}))
        elif policy_value == "none":
            findings.append(make_finding(DMARC_POLICY_NONE, "error", "DMARC p=none is monitoring only and does not enforce protection", {"tag": "p", "index": p_tag.index}))

    sp_tag = values.get("sp")
    subpolicy_value = ""
    if sp_tag is not None:
        subpolicy_value = sp_tag.value.lower()
        if subpolicy_value not in _POLICY_RANK:
            findings.append(make_finding(DMARC_POLICY_INVALID, "error", "DMARC sp value must be none, quarantine, or reject", {"tag": "sp", "index": sp_tag.index}))
        elif policy_value in _POLICY_RANK and _POLICY_RANK[subpolicy_value] < _POLICY_RANK[policy_value]:
            findings.append(make_finding(DMARC_SUBPOLICY_WEAKER, "warning", "DMARC subdomain policy is weaker than the organizational policy", {"tag": "sp", "index": sp_tag.index}))

    pct_value = 100
    pct_tag = values.get("pct")
    if pct_tag is not None:
        if not pct_tag.value.isdigit() or len(pct_tag.value) > 3:
            findings.append(make_finding(DMARC_PERCENT_INVALID, "error", "DMARC pct value must be an integer from 0 through 100", {"tag": "pct", "index": pct_tag.index}))
        else:
            pct_value = int(pct_tag.value, 10)
            if pct_value > 100:
                findings.append(make_finding(DMARC_PERCENT_INVALID, "error", "DMARC pct value must be an integer from 0 through 100", {"tag": "pct", "index": pct_tag.index}))
            elif pct_value == 0:
                findings.append(make_finding(DMARC_PARTIAL_PERCENT, "error", "DMARC pct=0 applies the policy to no messages", {"tag": "pct", "index": pct_tag.index, "actual": pct_value}))
            elif pct_value < 100:
                findings.append(make_finding(DMARC_PARTIAL_PERCENT, "warning", "DMARC pct applies the policy to only some messages", {"tag": "pct", "index": pct_tag.index, "actual": pct_value}))

    rua_count = 0
    ruf_count = 0
    rua_tag = values.get("rua")
    if rua_tag is None:
        findings.append(make_finding(DMARC_RUA_MISSING, "warning", "DMARC record has no aggregate reporting rua address"))
    else:
        rua_count = _validate_uri_list(rua_tag.value, findings, "rua", rua_tag.index)
    ruf_tag = values.get("ruf")
    if ruf_tag is not None:
        ruf_count = _validate_uri_list(ruf_tag.value, findings, "ruf", ruf_tag.index)

    for tag_name in ("adkim", "aspf"):
        tag = values.get(tag_name)
        if tag is not None and tag.value.lower() not in ("r", "s"):
            findings.append(make_finding(DMARC_TAG_VALUE_INVALID, "error", "DMARC alignment tag must be r or s", {"tag": tag_name, "index": tag.index}))

    fo_tag = values.get("fo")
    if fo_tag is not None:
        options = fo_tag.value.split(":")
        if not options or any(option not in ("0", "1", "d", "s") for option in options) or len(set(options)) != len(options):
            findings.append(make_finding(DMARC_TAG_VALUE_INVALID, "error", "DMARC fo value must be a unique colon-separated subset of 0, 1, d, and s", {"tag": "fo", "index": fo_tag.index}))

    rf_tag = values.get("rf")
    if rf_tag is not None:
        formats = rf_tag.value.split(":")
        if not formats or any(item != "afrf" for item in formats):
            findings.append(make_finding(DMARC_TAG_VALUE_INVALID, "error", "DMARC rf value currently supports only afrf", {"tag": "rf", "index": rf_tag.index}))

    ri_tag = values.get("ri")
    if ri_tag is not None:
        if not ri_tag.value.isdigit() or len(ri_tag.value) > 10:
            findings.append(make_finding(DMARC_TAG_VALUE_INVALID, "error", "DMARC ri value must be a positive 32 bit integer", {"tag": "ri", "index": ri_tag.index}))
        else:
            ri_value = int(ri_tag.value, 10)
            if ri_value < 1 or ri_value > 4294967295:
                findings.append(make_finding(DMARC_TAG_VALUE_INVALID, "error", "DMARC ri value must be a positive 32 bit integer", {"tag": "ri", "index": ri_tag.index}))

    stats = {
        "tags": len(tags),
        "policy": policy_value,
        "subdomain_policy": subpolicy_value,
        "pct": pct_value,
        "rua_count": rua_count,
        "ruf_count": ruf_count,
        "bytes": utf8_length(text),
    }
    return finalize_report("dmarc-record", findings, opts, stats=stats)
