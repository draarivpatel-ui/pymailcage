"""Email header injection defense and RFC 2047 encoded-word auditing."""

from __future__ import annotations

import base64
import binascii
import re
from typing import Any, Dict, Iterable, Iterator, List, Mapping, NamedTuple, Optional, Tuple

from ._unicode import (
    char_hex,
    coerce_text,
    first_unpaired_surrogate_index,
    is_control_character,
    is_format_or_bidi_character,
    is_noncharacter,
    scan_unicode_safety,
    truncate_utf8,
    utf8_length,
)
from .errors import (
    BARE_LINE_BREAK,
    CONTROL_CHARACTER,
    CRLF_INJECTION,
    DUPLICATE_SECURITY_HEADER,
    ENCODED_WORD_MALFORMED,
    ENCODED_WORD_TOO_LONG,
    ENCODED_WORD_UNSAFE_CONTENT,
    ENCODED_WORD_UNSUPPORTED_CHARSET,
    ENCODED_WORD_UNSUPPORTED_ENCODING,
    FOLDED_HEADER_INJECTION,
    HEADER_COUNT_EXCEEDED,
    HEADER_NAME_INVALID,
    HEADER_NAME_TOO_LONG,
    HEADER_VALUE_INVALID,
    HEADER_VALUE_TOO_LONG,
    INVALID_INPUT,
    INVALID_UTF8,
    MailCageError,
    RESOURCE_LIMIT,
    SMTP_SMUGGLING,
    UNPAIRED_SURROGATE,
)
from .policy import MailPolicy, normalize_policy
from .types import AuditReport, Finding, finalize_report, make_finding

_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
_FOLDING_RE = re.compile(r"\r\n[ \t]+")
_SMTP_SMUGGLING_RE = re.compile(
    r"(?:^|[\r\n])[ \t]*(?:MAIL[ \t]+FROM|RCPT[ \t]+TO|DATA|BDAT|RSET|EHLO|HELO|QUIT|VRFY|EXPN|NOOP|AUTH|STARTTLS|TURN|ATRN|ETRN|SOML|SAML|SEND|HELP)\b",
    re.IGNORECASE,
)
_DOT_BREAK_SMUGGLING_RE = re.compile(r"[\r\n]\.[\r\n]")
_BARE_LF_RE = re.compile(r"(?:^|[^\r])\n")
_BARE_CR_RE = re.compile(r"\r(?:[^\n]|$)")
_SECURITY_SENSITIVE_HEADERS = frozenset((
    "from",
    "sender",
    "reply-to",
    "return-path",
    "to",
    "cc",
    "bcc",
    "subject",
    "message-id",
    "date",
    "mime-version",
    "content-type",
    "content-transfer-encoding",
))
_ASCII_PRINTABLE_RE = re.compile(r"^[\x20-\x7e]*$")
_CHARSET_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_HEADER_FIELD_SHAPE_RE = re.compile(
    r"(?:^|[^0-9A-Za-z-])(?:from|sender|reply-to|return-path|to|cc|bcc|subject|message-id|date|mime-version|content-type|content-transfer-encoding)\s*:",
    re.IGNORECASE,
)


class EncodedWordResult(NamedTuple):
    ok: bool
    code: Optional[str] = None
    message: str = ""
    decoded: str = ""
    charset: str = ""
    encoding: str = ""


def _strict_b64decode(value: str) -> Optional[bytes]:
    if not value or len(value) % 4 != 0:
        return None
    try:
        decoded = base64.b64decode(value.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError, ValueError):
        return None
    try:
        if base64.b64encode(decoded).decode("ascii") != value:
            return None
    except (UnicodeEncodeError, ValueError):
        return None
    return decoded


def validate_encoded_word_token(token: str) -> EncodedWordResult:
    """Validate one RFC 2047 encoded-word and decode it when safe."""
    if len(token) > 75:
        return EncodedWordResult(False, ENCODED_WORD_TOO_LONG, "encoded-word exceeds the RFC 2047 75 character limit")
    if not token.startswith("=?") or not token.endswith("?="):
        return EncodedWordResult(False, ENCODED_WORD_MALFORMED, "encoded-word delimiters are malformed")
    inner = token[2:-2]
    parts = inner.split("?", 2)
    if len(parts) != 3 or not parts[0] or not parts[1] or not parts[2]:
        return EncodedWordResult(False, ENCODED_WORD_MALFORMED, "encoded-word fields are malformed")
    charset, encoding, encoded_text = parts
    if not _CHARSET_RE.match(charset):
        return EncodedWordResult(False, ENCODED_WORD_MALFORMED, "encoded-word charset label is malformed")
    if len(encoding) != 1 or not encoding.isalpha():
        return EncodedWordResult(False, ENCODED_WORD_MALFORMED, "encoded-word encoding label is malformed")
    if encoding.upper() not in ("B", "Q"):
        return EncodedWordResult(False, ENCODED_WORD_UNSUPPORTED_ENCODING, "encoded-word encoding is not B or Q")
    if not _ASCII_PRINTABLE_RE.match(encoded_text) or "?" in encoded_text or " " in encoded_text:
        return EncodedWordResult(False, ENCODED_WORD_MALFORMED, "encoded-word payload contains forbidden characters")
    normalized_charset = charset.upper().replace("_", "-")
    if normalized_charset not in ("UTF-8", "UTF8", "US-ASCII", "ASCII", "ISO-8859-1", "LATIN1"):
        return EncodedWordResult(False, ENCODED_WORD_UNSUPPORTED_CHARSET, "encoded-word charset is not in the audited safe set")
    if encoding in ("B", "b"):
        payload = _strict_b64decode(encoded_text)
        if payload is None:
            return EncodedWordResult(False, ENCODED_WORD_MALFORMED, "encoded-word Base64 payload is not strict canonical Base64")
    else:
        out = bytearray()
        index = 0
        while index < len(encoded_text):
            char = encoded_text[index]
            if char == "_":
                out.append(0x20)
                index += 1
                continue
            if char == "=":
                if index + 2 >= len(encoded_text) or not re.match(r"^[0-9A-Fa-f]{2}$", encoded_text[index + 1:index + 3]):
                    return EncodedWordResult(False, ENCODED_WORD_MALFORMED, "encoded-word Q payload has malformed hex escape")
                out.append(int(encoded_text[index + 1:index + 3], 16))
                index += 3
                continue
            code = ord(char)
            if code < 33 or code > 126 or char == "?":
                return EncodedWordResult(False, ENCODED_WORD_MALFORMED, "encoded-word Q payload has forbidden characters")
            out.append(code)
            index += 1
        payload = bytes(out)
    try:
        if normalized_charset in ("ISO-8859-1", "LATIN1"):
            decoded = payload.decode("latin-1", "strict")
        elif normalized_charset in ("US-ASCII", "ASCII"):
            decoded = payload.decode("ascii", "strict")
        else:
            decoded = payload.decode("utf-8", "strict")
    except (UnicodeDecodeError, ValueError):
        return EncodedWordResult(False, ENCODED_WORD_MALFORMED, "encoded-word payload is not valid for its charset")
    findings: List[Finding] = []
    scan_unicode_safety(decoded, "encoded-word", findings, {})
    if findings:
        return EncodedWordResult(False, ENCODED_WORD_UNSAFE_CONTENT, "decoded encoded-word contains control, bidirectional, or malformed Unicode data")
    if _HEADER_FIELD_SHAPE_RE.search(decoded):
        return EncodedWordResult(False, ENCODED_WORD_UNSAFE_CONTENT, "decoded encoded-word contains a security-sensitive header field name")
    return EncodedWordResult(True, decoded=decoded, charset=normalized_charset, encoding=encoding.upper())


def decode_encoded_words_for_audit(value: str) -> str:
    """Decode valid encoded-words and apply RFC 2047 whitespace elision.

    Linear whitespace between two adjacent valid encoded-words disappears when
    a mail reader composes the display text. Preserving that space during an
    audit would let an attacker split a header field name across words.
    """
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


def scan_encoded_words(value: str, findings: List[Finding], details: Optional[Mapping[str, Any]] = None) -> None:
    """Audit every encoded-word-shaped token in a header or display name."""
    base = dict(details or {})
    search_from = 0
    unsafe_in_value = False
    while search_from < len(value):
        start = value.find("=?", search_from)
        if start == -1:
            break
        end = value.find("?=", start + 2)
        if end == -1:
            findings.append(make_finding(
                ENCODED_WORD_MALFORMED,
                "error",
                "encoded-word starts without a closing delimiter",
                dict(base, position=start),
            ))
            search_from = start + 2
            continue
        token = value[start:end + 2]
        result = validate_encoded_word_token(token)
        if not result.ok:
            if result.code == ENCODED_WORD_UNSAFE_CONTENT:
                unsafe_in_value = True
            findings.append(make_finding(
                result.code or ENCODED_WORD_MALFORMED,
                "error",
                result.message,
                dict(base, position=start),
            ))
        search_from = end + 2

    decoded_value = decode_encoded_words_for_audit(value)
    if decoded_value != value and not unsafe_in_value and _HEADER_FIELD_SHAPE_RE.search(decoded_value):
        findings.append(make_finding(
            ENCODED_WORD_UNSAFE_CONTENT,
            "error",
            "adjacent decoded encoded-words form a security-sensitive header field name",
            base,
        ))


def replace_unsafe_encoded_words(value: str) -> str:
    """Remove malformed encoded-words while preserving safe encoded text."""
    decoded_value = decode_encoded_words_for_audit(value)
    remove_all = decoded_value != value and bool(_HEADER_FIELD_SHAPE_RE.search(decoded_value))
    output: List[str] = []
    cursor = 0
    while cursor < len(value):
        start = value.find("=?", cursor)
        if start == -1:
            output.append(value[cursor:])
            break
        output.append(value[cursor:start])
        end = value.find("?=", start + 2)
        if end == -1:
            output.append("[encoded-word-removed]")
            cursor = start + 2
            continue
        token = value[start:end + 2]
        result = validate_encoded_word_token(token)
        output.append("[encoded-word-removed]" if remove_all or not result.ok else token)
        cursor = end + 2
    return "".join(output)


def validate_header_name(name: Any, *, policy: Optional[Any] = None) -> AuditReport:
    """Validate one RFC 5322 header field name without throwing."""
    opts = normalize_policy(policy)
    findings: List[Finding] = []
    coercion = coerce_text(name, opts.max_input_bytes)
    if coercion.text is None:
        code = INVALID_UTF8 if coercion.invalid_utf8 else INVALID_INPUT
        findings.append(make_finding(code, "error", "header name must be valid UTF-8 text", {"actual": coercion.actual_type}))
        return finalize_report("header-name", findings, opts, normalized=None)
    text = coercion.text
    if coercion.truncated:
        findings.append(make_finding(HEADER_NAME_TOO_LONG, "error", "header name exceeds the configured input byte limit", {
            "limit": opts.max_input_bytes,
            "actual": coercion.byte_length,
        }))
    scan_unicode_safety(text, "header", findings, {})
    if len(text) == 0:
        findings.append(make_finding(HEADER_NAME_INVALID, "error", "header name is empty"))
    elif len(text) > opts.max_header_name_length:
        findings.append(make_finding(HEADER_NAME_TOO_LONG, "error", "header name exceeds the configured length limit", {
            "limit": opts.max_header_name_length,
            "actual": len(text),
        }))
    if text and not _HEADER_NAME_RE.match(text):
        findings.append(make_finding(HEADER_NAME_INVALID, "error", "header name is not an RFC token"))
    normalized = text.lower() if not findings else None
    return finalize_report("header-name", findings, opts, normalized=normalized)


def sanitize_header_value(value: Any, *, policy: Optional[Any] = None) -> str:
    """Return a deterministic single-line header value safe to serialize.

    Controls become spaces, format and bidirectional controls are removed, and
    malformed encoded-words are replaced by a fixed ASCII marker. Overlong
    input is truncated at Unicode codepoint boundaries.
    """
    opts = normalize_policy(policy)
    coercion = coerce_text(value, opts.max_input_bytes)
    if coercion.text is None:
        code = INVALID_UTF8 if coercion.invalid_utf8 else INVALID_INPUT
        raise MailCageError(code, "header value must be valid UTF-8 text", {"actual": coercion.actual_type})
    output: List[str] = []
    for char in coercion.text:
        if is_control_character(char):
            output.append(" ")
        elif is_format_or_bidi_character(char) or is_noncharacter(char) or 0xD800 <= ord(char) <= 0xDFFF:
            continue
        else:
            output.append(char)
    cleaned = re.sub(r"[ \t]+", " ", "".join(output)).strip()
    cleaned = replace_unsafe_encoded_words(cleaned)
    return truncate_utf8(cleaned, opts.max_header_value_bytes)


def encode_header_word(value: Any, *, policy: Optional[Any] = None) -> str:
    """Encode text as one strict RFC 2047 UTF-8 Base64 encoded-word."""
    opts = normalize_policy(policy)
    coercion = coerce_text(value, opts.max_input_bytes)
    if coercion.text is None:
        code = INVALID_UTF8 if coercion.invalid_utf8 else INVALID_INPUT
        raise MailCageError(code, "encoded-word input must be valid UTF-8 text", {"actual": coercion.actual_type})
    if coercion.truncated:
        raise MailCageError(RESOURCE_LIMIT, "encoded-word input exceeds the configured input byte limit", {
            "limit": opts.max_input_bytes,
            "actual": coercion.byte_length,
        })
    findings: List[Finding] = []
    scan_unicode_safety(coercion.text, "encoded-word", findings, {})
    if findings:
        first = findings[0]
        raise MailCageError(first.code, "encoded-word input contains control, bidirectional, or malformed Unicode data", first.details)
    try:
        payload = coercion.text.encode("utf-8", "strict")
    except UnicodeEncodeError as exc:
        raise MailCageError(UNPAIRED_SURROGATE, "encoded-word input contains malformed Unicode data") from exc
    token = "=?UTF-8?B?" + base64.b64encode(payload).decode("ascii") + "?="
    if len(token) > opts.max_encoded_word_length:
        raise MailCageError(ENCODED_WORD_TOO_LONG, "encoded-word exceeds the configured encoded-word length limit", {
            "limit": opts.max_encoded_word_length,
            "actual": len(token),
        })
    return token


class _HeaderEntry(NamedTuple):
    name: Any
    value: Any
    index: int
    source: str


def _push_entry(entries: List[_HeaderEntry], findings: List[Finding], opts: MailPolicy, name: Any, value: Any, index: int, source: str) -> bool:
    if len(entries) >= opts.max_header_count:
        findings.append(make_finding(HEADER_COUNT_EXCEEDED, "error", "header count exceeds the configured limit", {
            "limit": opts.max_header_count,
            "actual": len(entries) + 1,
        }))
        return False
    entries.append(_HeaderEntry(name, value, index, source))
    return True


def _normalize_raw_block(text: str, findings: List[Finding], opts: MailPolicy) -> List[_HeaderEntry]:
    entries: List[_HeaderEntry] = []
    if _SMTP_SMUGGLING_RE.search(text) or _DOT_BREAK_SMUGGLING_RE.search(text):
        findings.append(make_finding(SMTP_SMUGGLING, "critical", "raw header block contains an SMTP command smuggling shape"))
    lines = re.split(r"\r\n|\r|\n", text)
    current_index = -1
    logical_index = 0
    for line in lines:
        if line == "":
            continue
        if line[0] in (" ", "\t") and current_index != -1:
            old = entries[current_index]
            entries[current_index] = _HeaderEntry(old.name, str(old.value) + "\n" + line, old.index, old.source)
            continue
        colon = line.find(":")
        if colon <= 0:
            findings.append(make_finding(HEADER_NAME_INVALID, "error", "raw header line does not contain a header name followed by a colon", {"index": logical_index}))
            current_index = -1
            logical_index += 1
            continue
        name = line[:colon]
        value = line[colon + 1:].lstrip(" \t")
        if not _push_entry(entries, findings, opts, name, value, logical_index, "raw"):
            break
        current_index = len(entries) - 1
        logical_index += 1
    return entries


def _iter_pair_entries(headers: Iterable[Any], findings: List[Finding], opts: MailPolicy) -> List[_HeaderEntry]:
    entries: List[_HeaderEntry] = []
    try:
        iterator = iter(headers)
    except TypeError:
        findings.append(make_finding(INVALID_INPUT, "error", "headers must be a raw block, mapping, or iterable of pairs", {"actual": type(headers).__name__}))
        return entries
    index = 0
    while True:
        try:
            item = next(iterator)
        except StopIteration:
            break
        except Exception:
            findings.append(make_finding(INVALID_INPUT, "error", "header iterable raised while being read", {"index": index}))
            break
        if not isinstance(item, (tuple, list)) or len(item) != 2:
            findings.append(make_finding(INVALID_INPUT, "error", "header entries must contain exactly two items", {"index": index}))
            index += 1
            continue
        if not _push_entry(entries, findings, opts, item[0], item[1], index, "pairs"):
            break
        index += 1
    return entries


def normalize_header_entries(headers: Any, findings: List[Finding], opts: MailPolicy) -> List[_HeaderEntry]:
    if isinstance(headers, (str, bytes, bytearray, memoryview)):
        coercion = coerce_text(headers, opts.max_total_header_bytes)
        if coercion.text is None:
            code = INVALID_UTF8 if coercion.invalid_utf8 else INVALID_INPUT
            findings.append(make_finding(code, "error", "raw header block must be valid UTF-8 text", {"actual": coercion.actual_type}))
            return []
        if coercion.truncated:
            findings.append(make_finding(HEADER_VALUE_TOO_LONG, "error", "raw header block exceeds the configured total byte limit", {
                "limit": opts.max_total_header_bytes,
                "actual": coercion.byte_length,
            }))
            return []
        return _normalize_raw_block(coercion.text, findings, opts)

    if isinstance(headers, Mapping):
        entries: List[_HeaderEntry] = []
        index = 0
        try:
            iterator = iter(headers.items())
        except Exception:
            findings.append(make_finding(INVALID_INPUT, "error", "header mapping could not be read"))
            return entries
        while True:
            try:
                name, value = next(iterator)
            except StopIteration:
                break
            except Exception:
                findings.append(make_finding(INVALID_INPUT, "error", "header mapping could not be read", {"index": index}))
                break
            if isinstance(value, (list, tuple)) and not isinstance(value, (str, bytes, bytearray, memoryview)):
                for item in value:
                    if not _push_entry(entries, findings, opts, name, item, index, "mapping"):
                        return entries
                    index += 1
            else:
                if not _push_entry(entries, findings, opts, name, value, index, "mapping"):
                    return entries
                index += 1
        return entries

    if isinstance(headers, Iterable):
        return _iter_pair_entries(headers, findings, opts)

    findings.append(make_finding(INVALID_INPUT, "error", "headers must be a raw block, mapping, or iterable of pairs", {"actual": type(headers).__name__}))
    return []


def _coerce_component(value: Any, limit: int, findings: List[Finding], details: Mapping[str, Any], value_kind: str) -> Optional[str]:
    coercion = coerce_text(value, limit)
    if coercion.text is None:
        code = INVALID_UTF8 if coercion.invalid_utf8 else (HEADER_VALUE_INVALID if value_kind == "value" else HEADER_NAME_INVALID)
        findings.append(make_finding(code, "error", "header " + value_kind + " must be valid UTF-8 text", dict(details, actual=coercion.actual_type)))
        return None
    if coercion.truncated:
        length_code = HEADER_VALUE_TOO_LONG if value_kind == "value" else HEADER_NAME_TOO_LONG
        findings.append(make_finding(length_code, "error", "header " + value_kind + " exceeds the configured input byte limit", dict(details, limit=limit, actual=coercion.byte_length)))
    return coercion.text


def _has_bare_line_break(value: str) -> bool:
    return bool(_BARE_LF_RE.search(value) or _BARE_CR_RE.search(value))


def _audit_one_header_value(value: Any, entry: _HeaderEntry, findings: List[Finding], opts: MailPolicy) -> Optional[str]:
    details = {"header": entry.name if isinstance(entry.name, str) else type(entry.name).__name__, "index": entry.index}
    text = _coerce_component(value, opts.max_input_bytes, findings, details, "value")
    if text is None:
        return None
    if "\r" in text or "\n" in text:
        first_break = min([pos for pos in (text.find("\r"), text.find("\n")) if pos != -1])
        folding = _FOLDING_RE.search(text)
        if folding:
            findings.append(make_finding(FOLDED_HEADER_INJECTION, "critical", "header value contains folded-header injection", dict(details, position=folding.start())))
        if _SMTP_SMUGGLING_RE.search(text) or _DOT_BREAK_SMUGGLING_RE.search(text):
            findings.append(make_finding(SMTP_SMUGGLING, "critical", "header value contains an SMTP command smuggling shape", dict(details, position=first_break)))
        if _has_bare_line_break(text):
            findings.append(make_finding(BARE_LINE_BREAK, "critical", "header value contains a bare CR or LF line break", dict(details, position=first_break)))
        findings.append(make_finding(CRLF_INJECTION, "critical", "header value contains CR or LF", dict(details, position=first_break)))
    scan_unicode_safety(text, "header", findings, details)
    scan_encoded_words(text, findings, details)
    return text


def audit_headers(headers: Any, *, policy: Optional[Any] = None) -> AuditReport:
    """Audit a raw header block, mapping, or iterable of name-value pairs."""
    opts = normalize_policy(policy)
    findings: List[Finding] = []
    entries = normalize_header_entries(headers, findings, opts)
    total_bytes = 0
    security_counts: Dict[str, int] = {}

    for entry in entries:
        details = {"header": entry.name if isinstance(entry.name, str) else type(entry.name).__name__, "index": entry.index}
        name_text = _coerce_component(entry.name, opts.max_input_bytes, findings, details, "name")
        if name_text is None:
            pass
        else:
            total_bytes += utf8_length(name_text)
            if len(name_text) == 0 or not _HEADER_NAME_RE.match(name_text):
                findings.append(make_finding(HEADER_NAME_INVALID, "error", "header name is empty or not an RFC token", details))
            else:
                if len(name_text) > opts.max_header_name_length:
                    findings.append(make_finding(HEADER_NAME_TOO_LONG, "error", "header name exceeds the configured length limit", dict(details, limit=opts.max_header_name_length, actual=len(name_text))))
                canonical = name_text.lower()
                if canonical in _SECURITY_SENSITIVE_HEADERS:
                    security_counts[canonical] = security_counts.get(canonical, 0) + 1
        value_text = _audit_one_header_value(entry.value, entry, findings, opts)
        if value_text is not None:
            value_bytes = utf8_length(value_text)
            total_bytes += value_bytes
            if value_bytes > opts.max_header_value_bytes:
                findings.append(make_finding(HEADER_VALUE_TOO_LONG, "error", "header value exceeds the configured byte limit", dict(details, limit=opts.max_header_value_bytes, actual=value_bytes)))

    if total_bytes > opts.max_total_header_bytes:
        findings.append(make_finding(HEADER_VALUE_TOO_LONG, "error", "header block exceeds the configured total byte limit", {
            "limit": opts.max_total_header_bytes,
            "actual": total_bytes,
        }))

    duplicate_security_headers = 0
    for name, count in sorted(security_counts.items()):
        if count > 1:
            duplicate_security_headers += 1
            findings.append(make_finding(DUPLICATE_SECURITY_HEADER, "error", "security-sensitive header appears more than once", {
                "header": name,
                "actual": count,
            }))

    stats = {
        "count": len(entries),
        "total_bytes": total_bytes,
        "duplicate_security_headers": duplicate_security_headers,
        "security_sensitive_count": len(security_counts),
    }
    return finalize_report("headers", findings, opts, stats=stats)
