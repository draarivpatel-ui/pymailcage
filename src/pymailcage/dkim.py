"""Offline DKIM key TXT record policy linting and key strength inspection."""

from __future__ import annotations

import base64
import binascii
import re
from typing import Any, Dict, List, NamedTuple, Optional, Tuple

from ._unicode import coerce_text, scan_unicode_safety, utf8_length
from .errors import (
    DKIM_DUPLICATE_TAG,
    DKIM_KEY_BASE64_INVALID,
    DKIM_KEY_MISSING,
    DKIM_KEY_PARSE_UNUSUAL,
    DKIM_KEY_REVOKED,
    DKIM_RECORD_INVALID,
    DKIM_TAG_INVALID,
    DKIM_TAG_VALUE_INVALID,
    DKIM_TEST_MODE,
    DKIM_UNKNOWN_TAG,
    DKIM_VERSION_INVALID,
    DKIM_VERSION_MISSING,
    DKIM_WEAK_HASH,
    DKIM_WEAK_RSA_KEY,
    INVALID_INPUT,
    INVALID_UTF8,
)
from .policy import normalize_policy
from .types import AuditReport, Finding, finalize_report, make_finding

_KNOWN_TAGS = frozenset(("v", "h", "k", "n", "p", "s", "t", "g"))
_RSA_OID = bytes.fromhex("2a864886f70d010101")
_ED25519_OID = bytes.fromhex("2b6570")


class _Tag(NamedTuple):
    name: str
    value: str
    index: int


class _KeyInfo(NamedTuple):
    key_type: str
    bits: int
    structure: str


def _parse_tags(text: str, findings: List[Finding], max_terms: int) -> List[_Tag]:
    segments = text.split(";")
    if len(segments) > max_terms:
        findings.append(make_finding(DKIM_RECORD_INVALID, "error", "DKIM record exceeds the configured tag limit", {"limit": max_terms, "actual": len(segments)}))
        segments = segments[:max_terms]
    tags: List[_Tag] = []
    for index, segment in enumerate(segments):
        stripped = segment.strip(" ")
        if stripped == "":
            if index == len(segments) - 1 and len(segments) > 1:
                continue
            findings.append(make_finding(DKIM_TAG_INVALID, "error", "DKIM record contains an empty tag segment", {"index": index}))
            continue
        if "=" not in stripped:
            findings.append(make_finding(DKIM_TAG_INVALID, "error", "DKIM tag segment does not contain an equals sign", {"index": index}))
            continue
        name, value = stripped.split("=", 1)
        name = name.strip(" ").lower()
        value = value.strip(" ")
        if not re.match(r"^[a-z][a-z0-9]*$", name):
            findings.append(make_finding(DKIM_TAG_INVALID, "error", "DKIM tag name is malformed", {"index": index, "tag": name}))
            continue
        tags.append(_Tag(name, value, index))
    return tags


def _read_der_length(data: bytes, position: int) -> Optional[Tuple[int, int]]:
    if position >= len(data):
        return None
    first = data[position]
    position += 1
    if first < 0x80:
        return first, position
    count = first & 0x7F
    if count == 0 or count > 4 or position + count > len(data):
        return None
    if data[position] == 0:
        return None
    length = int.from_bytes(data[position:position + count], "big")
    if length < 0x80:
        return None
    return length, position + count


def _read_tlv(data: bytes, position: int) -> Optional[Tuple[int, bytes, int]]:
    if position >= len(data):
        return None
    tag = data[position]
    if tag & 0x1F == 0x1F:
        return None
    parsed_length = _read_der_length(data, position + 1)
    if parsed_length is None:
        return None
    length, content_position = parsed_length
    end = content_position + length
    if end > len(data):
        return None
    return tag, data[content_position:end], end


def _integer_value(content: bytes) -> Optional[int]:
    if not content:
        return None
    if len(content) > 1 and content[0] == 0 and content[1] < 0x80:
        return None
    if content[0] & 0x80:
        return None
    return int.from_bytes(content, "big", signed=False)


def _parse_rsa_sequence(data: bytes) -> Optional[Tuple[int, int]]:
    outer = _read_tlv(data, 0)
    if outer is None or outer[0] != 0x30 or outer[2] != len(data):
        return None
    first = _read_tlv(outer[1], 0)
    if first is None or first[0] != 0x02:
        return None
    second = _read_tlv(outer[1], first[2])
    if second is None or second[0] != 0x02 or second[2] != len(outer[1]):
        return None
    modulus = _integer_value(first[1])
    exponent = _integer_value(second[1])
    if modulus is None or exponent is None or modulus <= 0 or exponent < 3:
        return None
    return modulus.bit_length(), exponent


def _parse_key_structure(data: bytes) -> Optional[_KeyInfo]:
    outer = _read_tlv(data, 0)
    if outer is None or outer[0] != 0x30 or outer[2] != len(data):
        return None

    direct_rsa = _parse_rsa_sequence(data)
    if direct_rsa is not None:
        return _KeyInfo("rsa", direct_rsa[0], "pkcs1")

    first = _read_tlv(outer[1], 0)
    if first is None or first[0] != 0x30:
        return None
    oid_item = _read_tlv(first[1], 0)
    if oid_item is None or oid_item[0] != 0x06:
        return None
    oid = oid_item[1]
    parameters = _read_tlv(first[1], oid_item[2])
    if oid == _RSA_OID:
        if parameters is None or parameters[0] != 0x05 or parameters[1] != b"" or parameters[2] != len(first[1]):
            return None
    elif oid == _ED25519_OID:
        if parameters is not None:
            return None
    second = _read_tlv(outer[1], first[2])
    if second is None or second[2] != len(outer[1]) or second[0] != 0x03:
        return None
    bitstring = second[1]
    if len(bitstring) < 2 or bitstring[0] != 0:
        return None
    payload = bitstring[1:]
    if oid == _RSA_OID:
        parsed_rsa = _parse_rsa_sequence(payload)
        if parsed_rsa is None:
            return None
        return _KeyInfo("rsa", parsed_rsa[0], "spki")
    if oid == _ED25519_OID:
        if len(payload) != 32:
            return None
        return _KeyInfo("ed25519", 256, "spki")
    return None


def _strict_decode_key(value: str) -> Optional[bytes]:
    compact = re.sub(r" +", "", value)
    if compact == "" or len(compact) % 4 != 0:
        return None
    try:
        decoded = base64.b64decode(compact.encode("ascii"), validate=True)
        if base64.b64encode(decoded).decode("ascii") != compact:
            return None
    except (binascii.Error, UnicodeEncodeError, ValueError):
        return None
    return decoded


def audit_dkim_record(record: Any, *, policy: Optional[Any] = None) -> AuditReport:
    """Audit one DKIM selector key TXT record offline."""
    opts = normalize_policy(policy)
    findings: List[Finding] = []
    coercion = coerce_text(record, opts.max_record_length)
    if coercion.text is None:
        code = INVALID_UTF8 if coercion.invalid_utf8 else INVALID_INPUT
        findings.append(make_finding(code, "error", "DKIM record must be valid UTF-8 text", {"actual": coercion.actual_type}))
        return finalize_report("dkim-record", findings, opts)
    text = coercion.text
    if coercion.truncated:
        findings.append(make_finding(DKIM_RECORD_INVALID, "error", "DKIM record exceeds the configured byte limit", {"limit": opts.max_record_length, "actual": coercion.byte_length}))
    scan_unicode_safety(text, "dkim-record", findings, {})
    if any(ord(char) >= 128 for char in text):
        findings.append(make_finding(DKIM_RECORD_INVALID, "error", "DKIM record must be ASCII"))

    tags = _parse_tags(text, findings, opts.max_record_terms)
    values: Dict[str, _Tag] = {}
    for tag in tags:
        if tag.name in values:
            findings.append(make_finding(DKIM_DUPLICATE_TAG, "error", "DKIM tag appears more than once", {"tag": tag.name, "index": tag.index}))
            continue
        values[tag.name] = tag
        if tag.name not in _KNOWN_TAGS:
            findings.append(make_finding(DKIM_UNKNOWN_TAG, "warning", "DKIM record contains an unknown tag", {"tag": tag.name, "index": tag.index}))
        if tag.value == "" and tag.name != "p":
            findings.append(make_finding(DKIM_TAG_VALUE_INVALID, "error", "DKIM tag value is empty", {"tag": tag.name, "index": tag.index}))

    first = tags[0] if tags else None
    version_tag = values.get("v")
    if version_tag is None:
        findings.append(make_finding(DKIM_VERSION_MISSING, "warning", "DKIM record does not contain the recommended v=DKIM1 tag"))
    elif first is None or first.name != "v" or first.value != "DKIM1":
        findings.append(make_finding(DKIM_VERSION_INVALID, "error", "DKIM version tag must be first and exactly v=DKIM1", {"index": 0}))

    key_type = values.get("k").value.lower() if values.get("k") is not None else "rsa"
    if key_type not in ("rsa", "ed25519"):
        findings.append(make_finding(DKIM_TAG_VALUE_INVALID, "error", "DKIM k value must be rsa or ed25519", {"tag": "k", "index": values["k"].index}))

    key_bits = 0
    key_structure = ""
    p_tag = values.get("p")
    if p_tag is None:
        findings.append(make_finding(DKIM_KEY_MISSING, "error", "DKIM record does not contain the required p tag"))
    elif p_tag.value == "":
        findings.append(make_finding(DKIM_KEY_REVOKED, "warning", "DKIM p tag is empty, which intentionally revokes the key", {"tag": "p", "index": p_tag.index}))
    else:
        decoded = _strict_decode_key(p_tag.value)
        if decoded is None:
            findings.append(make_finding(DKIM_KEY_BASE64_INVALID, "error", "DKIM p value is not strict canonical Base64", {"tag": "p", "index": p_tag.index}))
        else:
            info = _parse_key_structure(decoded)
            if key_type == "ed25519" and len(decoded) == 32:
                info = _KeyInfo("ed25519", 256, "raw")
            if info is None or info.key_type != key_type:
                findings.append(make_finding(DKIM_KEY_PARSE_UNUSUAL, "error", "DKIM public key is valid Base64 but its key structure could not be verified", {"tag": "p", "index": p_tag.index}))
            else:
                key_bits = info.bits
                key_structure = info.structure
                if info.key_type == "rsa":
                    if info.bits < 1024:
                        findings.append(make_finding(DKIM_WEAK_RSA_KEY, "critical", "DKIM RSA key is below 1024 bits", {"actual": info.bits}))
                    elif info.bits < 2048:
                        findings.append(make_finding(DKIM_WEAK_RSA_KEY, "error", "DKIM RSA key is below the 2048 bit security baseline", {"actual": info.bits}))
                elif info.key_type == "ed25519" and info.bits != 256:
                    findings.append(make_finding(DKIM_KEY_PARSE_UNUSUAL, "warning", "DKIM Ed25519 key does not have the expected 256 bit size", {"actual": info.bits}))

    h_tag = values.get("h")
    if h_tag is not None:
        hashes = h_tag.value.lower().split(":")
        if not hashes or any(item not in ("sha1", "sha256") for item in hashes) or len(set(hashes)) != len(hashes):
            findings.append(make_finding(DKIM_TAG_VALUE_INVALID, "error", "DKIM h value must be a unique colon-separated list of sha1 or sha256", {"tag": "h", "index": h_tag.index}))
        elif "sha1" in hashes:
            findings.append(make_finding(DKIM_WEAK_HASH, "warning", "DKIM h value permits the weak SHA-1 hash algorithm", {"tag": "h", "index": h_tag.index}))

    s_tag = values.get("s")
    if s_tag is not None:
        services = s_tag.value.lower().split(":")
        if not services or any(item not in ("*", "email") for item in services) or len(set(services)) != len(services):
            findings.append(make_finding(DKIM_TAG_VALUE_INVALID, "error", "DKIM s value must be a unique colon-separated list containing only email or wildcard", {"tag": "s", "index": s_tag.index}))

    t_tag = values.get("t")
    if t_tag is not None:
        flags = t_tag.value.lower().split(":")
        if not flags or any(item not in ("y", "s") for item in flags) or len(set(flags)) != len(flags):
            findings.append(make_finding(DKIM_TAG_VALUE_INVALID, "error", "DKIM t value must be a unique colon-separated list of y or s", {"tag": "t", "index": t_tag.index}))
        elif "y" in flags:
            findings.append(make_finding(DKIM_TEST_MODE, "warning", "DKIM t=y marks the key as test mode", {"tag": "t", "index": t_tag.index}))

    stats = {
        "tags": len(tags),
        "key_type": key_type,
        "key_bits": key_bits,
        "key_structure": key_structure,
        "revoked": p_tag is not None and p_tag.value == "",
        "bytes": utf8_length(text),
    }
    return finalize_report("dkim-record", findings, opts, stats=stats)
