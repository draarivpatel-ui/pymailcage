"""Unicode safety, strict byte decoding, and deterministic UTF-8 bounds."""

from __future__ import annotations

import unicodedata
from typing import Any, List, Mapping, NamedTuple, Optional

from .errors import BIDI_CONTROL, CONTROL_CHARACTER, UNPAIRED_SURROGATE, UNICODE_NONCHARACTER
from .types import Finding, make_finding


class TextCoercion(NamedTuple):
    text: Optional[str]
    invalid_utf8: bool
    truncated: bool
    actual_type: str
    byte_length: int


def normalize_surrogate_pairs(value: str) -> str:
    """Combine UTF-16-style surrogate pairs and leave lone surrogates visible."""
    output: List[str] = []
    index = 0
    changed = False
    while index < len(value):
        code = ord(value[index])
        if 0xD800 <= code <= 0xDBFF and index + 1 < len(value):
            low = ord(value[index + 1])
            if 0xDC00 <= low <= 0xDFFF:
                output.append(chr(0x10000 + ((code - 0xD800) << 10) + low - 0xDC00))
                index += 2
                changed = True
                continue
        output.append(value[index])
        index += 1
    return "".join(output) if changed else value


def first_unpaired_surrogate_index(value: str) -> int:
    for index, char in enumerate(value):
        code = ord(char)
        if 0xD800 <= code <= 0xDFFF:
            return index
    return -1


def has_unpaired_surrogates(value: str) -> bool:
    return first_unpaired_surrogate_index(value) != -1


def _utf8_unit_length(codepoint: int) -> int:
    if codepoint < 0x80:
        return 1
    if codepoint < 0x800:
        return 2
    if codepoint < 0x10000:
        return 3
    return 4


def utf8_length(value: str) -> int:
    """Return the UTF-8 byte length without raising on lone surrogates."""
    return sum(_utf8_unit_length(ord(char)) for char in value)


def truncate_utf8(value: str, max_bytes: int) -> str:
    """Truncate at a codepoint boundary without invoking a codec."""
    if utf8_length(value) <= max_bytes:
        return value
    output: List[str] = []
    total = 0
    for char in value:
        size = _utf8_unit_length(ord(char))
        if total + size > max_bytes:
            break
        output.append(char)
        total += size
    return "".join(output)


def is_control_character(char: str) -> bool:
    code = ord(char)
    return code <= 0x1F or 0x7F <= code <= 0x9F or code in (0x2028, 0x2029)


def is_format_or_bidi_character(char: str) -> bool:
    return unicodedata.category(char) == "Cf"


def is_noncharacter(char: str) -> bool:
    code = ord(char)
    return 0xFDD0 <= code <= 0xFDEF or (code & 0xFFFE) == 0xFFFE and code <= 0x10FFFF


def char_hex(char: str) -> str:
    return "U+" + format(ord(char), "04X")


def scan_unicode_safety(
    value: str,
    context: str,
    findings: List[Finding],
    details: Optional[Mapping[str, Any]] = None,
) -> None:
    """Append bounded findings for malformed or deceptive Unicode input."""
    base = dict(details or {})
    surrogate_position = first_unpaired_surrogate_index(value)
    if surrogate_position != -1:
        findings.append(make_finding(
            UNPAIRED_SURROGATE,
            "error",
            "input contains an unpaired surrogate",
            dict(base, position=surrogate_position),
        ))
    control_position = -1
    control_char = ""
    bidi_position = -1
    bidi_char = ""
    noncharacter_position = -1
    noncharacter_char = ""
    for index, char in enumerate(value):
        if control_position == -1 and is_control_character(char):
            control_position = index
            control_char = char
        if bidi_position == -1 and is_format_or_bidi_character(char):
            bidi_position = index
            bidi_char = char
        if noncharacter_position == -1 and is_noncharacter(char):
            noncharacter_position = index
            noncharacter_char = char
        if control_position != -1 and bidi_position != -1 and noncharacter_position != -1:
            break
    severity = "critical" if context == "header" else "error"
    if control_position != -1:
        findings.append(make_finding(
            CONTROL_CHARACTER,
            severity,
            "input contains a C0, C1, DEL, or Unicode line-break control character",
            dict(base, position=control_position, value=char_hex(control_char)),
        ))
    if bidi_position != -1:
        findings.append(make_finding(
            BIDI_CONTROL,
            severity,
            "input contains a bidirectional or format control character",
            dict(base, position=bidi_position, value=char_hex(bidi_char)),
        ))
    if noncharacter_position != -1:
        findings.append(make_finding(
            UNICODE_NONCHARACTER,
            "error",
            "input contains a Unicode noncharacter",
            dict(base, position=noncharacter_position, value=char_hex(noncharacter_char)),
        ))


def _decode_bytes_prefix(data: bytes) -> Optional[str]:
    try:
        return data.decode("utf-8", "strict")
    except UnicodeDecodeError as exc:
        if exc.start < max(0, len(data) - 4):
            return None
    for end in range(len(data) - 1, max(-1, len(data) - 5), -1):
        try:
            return data[:end].decode("utf-8", "strict")
        except UnicodeDecodeError:
            continue
    return None


def coerce_text(value: Any, max_bytes: int) -> TextCoercion:
    """Coerce str or UTF-8 bytes into text without leaking codec exceptions."""
    if isinstance(value, str):
        normalized = normalize_surrogate_pairs(value)
        length = utf8_length(normalized)
        if length > max_bytes:
            return TextCoercion(truncate_utf8(normalized, max_bytes), False, True, "str", length)
        return TextCoercion(normalized, False, False, "str", length)
    if isinstance(value, (bytes, bytearray, memoryview)):
        try:
            byte_view = value.cast("B") if isinstance(value, memoryview) else value
            raw_length = len(byte_view)
            truncated = raw_length > max_bytes
            raw = bytes(byte_view[:max_bytes]) if truncated else bytes(byte_view)
        except (TypeError, ValueError):
            return TextCoercion(None, False, False, type(value).__name__, 0)
        if truncated:
            decoded = _decode_bytes_prefix(raw)
        else:
            try:
                decoded = raw.decode("utf-8", "strict")
            except UnicodeDecodeError:
                decoded = None
        if decoded is None:
            return TextCoercion(None, True, truncated, type(value).__name__, raw_length)
        return TextCoercion(normalize_surrogate_pairs(decoded), False, truncated, type(value).__name__, raw_length)
    if value is None:
        actual = "NoneType"
    else:
        actual = type(value).__name__
    return TextCoercion(None, False, False, actual, 0)


def neutralize_text(value: Any) -> str:
    """Render text safely for a terminal by escaping every unsafe codepoint."""
    if not isinstance(value, str):
        value = str(value)
    output: List[str] = []
    for char in normalize_surrogate_pairs(value):
        code = ord(char)
        if is_control_character(char) or is_format_or_bidi_character(char) or 0xD800 <= code <= 0xDFFF or is_noncharacter(char):
            output.append("<U+" + format(code, "04X") + ">")
        elif code > 0x7E:
            output.append(char)
        else:
            output.append(char)
    return "".join(output)
