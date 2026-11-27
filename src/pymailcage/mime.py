"""MIME boundary validation and Content-Disposition filename hardening."""

from __future__ import annotations

import re
from typing import Any, List, Optional

from ._unicode import coerce_text, is_control_character, is_format_or_bidi_character, is_noncharacter, scan_unicode_safety, utf8_length
from .errors import (
    FILENAME_INPUT_TOO_LONG,
    INVALID_INPUT,
    INVALID_UTF8,
    MIME_BOUNDARY_CHARACTER,
    MIME_BOUNDARY_INVALID,
    MIME_BOUNDARY_TOO_LONG,
    RESOURCE_LIMIT,
    MailCageError,
)
from .policy import normalize_policy
from .types import AuditReport, Finding, finalize_report, make_finding

# A conservative printable subset of RFC 2046 bchars. Whitespace is excluded
# because boundary parameters are frequently concatenated or reparsed unsafe.
_BOUNDARY_RE = re.compile(r"^[A-Za-z0-9'()+_,./:=?-]+$")
_SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9._ -]+$")
_WINDOWS_RESERVED = frozenset(
    ("CON", "PRN", "AUX", "NUL")
    + tuple("COM" + str(index) for index in range(1, 10))
    + tuple("LPT" + str(index) for index in range(1, 10))
)
_EXECUTABLE_EXTENSIONS = frozenset((
    "exe", "bat", "cmd", "com", "msi", "msp", "mst", "cpl", "scr", "ps1",
    "psm1", "psd1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "wsc", "hta",
    "lnk", "url", "dll", "sys", "drv", "ocx", "apk", "ipa", "jar", "reg",
    "inf", "scf", "iso", "img", "dmg", "app", "command", "workflow",
))


def validate_mime_boundary(boundary: Any, *, policy: Optional[Any] = None) -> AuditReport:
    """Validate a MIME boundary without throwing.

    The accepted character set is deliberately narrower than RFC 2046: spaces,
    quotes, semicolons, backslashes, controls, and non-ASCII text are rejected
    so the value cannot break out of a Content-Type parameter.
    """
    opts = normalize_policy(policy)
    findings: List[Finding] = []
    coercion = coerce_text(boundary, opts.max_input_bytes)
    if coercion.text is None:
        code = INVALID_UTF8 if coercion.invalid_utf8 else INVALID_INPUT
        findings.append(make_finding(code, "error", "MIME boundary must be valid UTF-8 text", {"actual": coercion.actual_type}))
        return finalize_report("mime-boundary", findings, opts, normalized=None)
    text = coercion.text
    scan_unicode_safety(text, "mime-boundary", findings, {})
    if len(text) == 0:
        findings.append(make_finding(MIME_BOUNDARY_INVALID, "error", "MIME boundary is empty"))
    elif text.endswith("--"):
        findings.append(make_finding(MIME_BOUNDARY_INVALID, "error", "MIME boundary ends in a closing-delimiter shaped double hyphen"))
    if len(text) > opts.max_mime_boundary_length:
        findings.append(make_finding(MIME_BOUNDARY_TOO_LONG, "error", "MIME boundary exceeds the configured length limit", {
            "limit": opts.max_mime_boundary_length,
            "actual": len(text),
        }))
    if coercion.truncated:
        findings.append(make_finding(MIME_BOUNDARY_TOO_LONG, "error", "MIME boundary input exceeds the configured input byte limit", {
            "limit": opts.max_input_bytes,
            "actual": coercion.byte_length,
        }))
    if text and not _BOUNDARY_RE.match(text):
        findings.append(make_finding(MIME_BOUNDARY_CHARACTER, "error", "MIME boundary contains characters outside the hardened printable subset"))
    normalized = text if not findings else None
    stats = {"length": len(text), "bytes": utf8_length(text)}
    return finalize_report("mime-boundary", findings, opts, stats=stats, normalized=normalized)


def _strip_windows_edges(value: str) -> str:
    previous = None
    while previous != value:
        previous = value
        value = value.strip(" .")
    return value


def sanitize_content_disposition_filename(filename: Any, *, policy: Optional[Any] = None) -> str:
    """Return a conservative ASCII basename safe for a quoted filename parameter.

    The sanitizer removes path semantics rather than trying to preserve them,
    replaces header parameter metacharacters, truncates deterministically,
    prefixes Windows device names, and neutralizes executable extensions even
    when they are hidden behind a harmless-looking earlier extension.
    """
    opts = normalize_policy(policy)
    if opts.max_filename_bytes < 1:
        raise MailCageError(RESOURCE_LIMIT, "max_filename_bytes must permit a nonempty safe filename", {"limit": opts.max_filename_bytes})
    coercion = coerce_text(filename, opts.max_input_bytes)
    if coercion.text is None:
        code = INVALID_UTF8 if coercion.invalid_utf8 else INVALID_INPUT
        raise MailCageError(code, "filename must be valid UTF-8 text", {"actual": coercion.actual_type})
    text = coercion.text.replace("\\", "/")
    if "/" in text:
        text = text.rsplit("/", 1)[1]

    output = []
    for char in text:
        codepoint = ord(char)
        if is_control_character(char) or is_format_or_bidi_character(char) or is_noncharacter(char) or 0xD800 <= codepoint <= 0xDFFF:
            output.append("_")
        elif codepoint < 128 and (char.isalnum() or char in "._- "):
            output.append(char)
        else:
            output.append("_")
    cleaned = re.sub(r" +", " ", "".join(output))
    cleaned = _strip_windows_edges(cleaned)
    if cleaned in ("", ".", ".."):
        cleaned = "file"

    parts = cleaned.split(".")
    if parts:
        stem = parts[0].upper()
        if stem in _WINDOWS_RESERVED:
            parts[0] = "_" + parts[0]
    for index, part in enumerate(parts):
        if index > 0 and part.lower() in _EXECUTABLE_EXTENSIONS:
            parts[index] = "_" + part
    cleaned = ".".join(parts)
    cleaned = _strip_windows_edges(cleaned)
    if not cleaned:
        cleaned = "file"

    if len(cleaned) > opts.max_filename_bytes:
        cleaned = cleaned[:opts.max_filename_bytes]
        cleaned = _strip_windows_edges(cleaned)
        if not cleaned:
            cleaned = "file"[:opts.max_filename_bytes]
    if not _SAFE_FILENAME_RE.match(cleaned) or "/" in cleaned or "\\" in cleaned:
        cleaned = re.sub(r"[^A-Za-z0-9._ -]", "_", cleaned)
        cleaned = _strip_windows_edges(cleaned) or "file"
    return cleaned
