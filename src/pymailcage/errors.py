"""Typed errors and stable public error codes for pymailcage."""

from __future__ import annotations

from types import MappingProxyType
from typing import Any, Mapping, Optional

from ._freeze import freeze_value

_ERROR_NAMES = (
    "INVALID_INPUT",
    "INVALID_OPTIONS",
    "INVALID_UTF8",
    "RESOURCE_LIMIT",
    "CONTROL_CHARACTER",
    "BIDI_CONTROL",
    "UNPAIRED_SURROGATE",
    "UNICODE_NONCHARACTER",
    "CRLF_INJECTION",
    "FOLDED_HEADER_INJECTION",
    "SMTP_SMUGGLING",
    "BARE_LINE_BREAK",
    "HEADER_NAME_INVALID",
    "HEADER_NAME_TOO_LONG",
    "HEADER_VALUE_INVALID",
    "HEADER_VALUE_TOO_LONG",
    "HEADER_COUNT_EXCEEDED",
    "DUPLICATE_SECURITY_HEADER",
    "ENCODED_WORD_MALFORMED",
    "ENCODED_WORD_UNSUPPORTED_CHARSET",
    "ENCODED_WORD_UNSUPPORTED_ENCODING",
    "ENCODED_WORD_UNSAFE_CONTENT",
    "ENCODED_WORD_TOO_LONG",
    "ADDRESS_INPUT_TOO_LONG",
    "ADDRESS_TOO_LONG",
    "ADDRESS_SYNTAX",
    "EMPTY_LOCAL_PART",
    "EMPTY_DOMAIN",
    "LOCAL_PART_TOO_LONG",
    "LOCAL_PART_SYNTAX",
    "LOCAL_PART_DOT_SYNTAX",
    "INTERNATIONALIZED_LOCAL_PART",
    "QUOTED_LOCAL_PART",
    "COMMENT_FORBIDDEN",
    "SOURCE_ROUTE_FORBIDDEN",
    "IP_LITERAL_DOMAIN",
    "NUMERIC_IP_DOMAIN",
    "DOMAIN_TOO_LONG",
    "DOMAIN_LABEL_TOO_LONG",
    "DOMAIN_SYNTAX",
    "DOMAIN_LABEL_SYNTAX",
    "DOMAIN_DOT_SYNTAX",
    "PUNYCODE_DOMAIN",
    "INTERNATIONALIZED_DOMAIN",
    "MIXED_SCRIPT_DOMAIN",
    "CONFUSABLE_SCRIPT_DOMAIN",
    "DISPLAY_NAME_INVALID",
    "DISPLAY_NAME_SPOOFING",
    "DISPLAY_NAME_CONTAINS_ADDRESS",
    "MULTIPLE_ANGLE_ADDRESSES",
    "MIME_BOUNDARY_INVALID",
    "MIME_BOUNDARY_TOO_LONG",
    "MIME_BOUNDARY_CHARACTER",
    "FILENAME_INPUT_TOO_LONG",
    "SPF_RECORD_INVALID",
    "SPF_VERSION_INVALID",
    "SPF_MECHANISM_INVALID",
    "SPF_MODIFIER_INVALID",
    "SPF_UNKNOWN_MODIFIER",
    "SPF_DOMAIN_INVALID",
    "SPF_MACRO_PRESENT",
    "SPF_IP_INVALID",
    "SPF_LOOKUP_LIMIT",
    "SPF_DEPRECATED_PTR",
    "SPF_ALL_PASS",
    "SPF_ALL_NEUTRAL",
    "SPF_ALL_SOFTFAIL",
    "SPF_NO_ALL_OR_REDIRECT",
    "SPF_BROAD_CIDR",
    "SPF_DUPLICATE_MECHANISM",
    "SPF_REDIRECT_WITH_ALL",
    "SPF_UNREACHABLE_AFTER_ALL",
    "DMARC_RECORD_INVALID",
    "DMARC_VERSION_INVALID",
    "DMARC_TAG_INVALID",
    "DMARC_DUPLICATE_TAG",
    "DMARC_UNKNOWN_TAG",
    "DMARC_POLICY_MISSING",
    "DMARC_POLICY_INVALID",
    "DMARC_POLICY_NONE",
    "DMARC_SUBPOLICY_WEAKER",
    "DMARC_PERCENT_INVALID",
    "DMARC_PARTIAL_PERCENT",
    "DMARC_RUA_MISSING",
    "DMARC_URI_INVALID",
    "DMARC_TAG_VALUE_INVALID",
    "DKIM_RECORD_INVALID",
    "DKIM_VERSION_INVALID",
    "DKIM_VERSION_MISSING",
    "DKIM_TAG_INVALID",
    "DKIM_DUPLICATE_TAG",
    "DKIM_UNKNOWN_TAG",
    "DKIM_KEY_MISSING",
    "DKIM_KEY_REVOKED",
    "DKIM_KEY_BASE64_INVALID",
    "DKIM_KEY_PARSE_UNUSUAL",
    "DKIM_WEAK_RSA_KEY",
    "DKIM_WEAK_HASH",
    "DKIM_TEST_MODE",
    "DKIM_TAG_VALUE_INVALID",
)

for _name in _ERROR_NAMES:
    globals()[_name] = "PYMAILCAGE_" + _name

ERROR_CODES = MappingProxyType({name: globals()[name] for name in _ERROR_NAMES})


class MailCageError(Exception):
    """Exception raised by strict parsers and encoders.

    The exception deliberately keeps attacker-controlled input out of its
    string form. Structured, immutable details are available through the
    ``details`` mapping when a caller needs positions or limits.
    """

    def __init__(self, code: str, message: str, details: Optional[Mapping[str, Any]] = None, **extra: Any) -> None:
        if not isinstance(code, str) or not code.startswith("PYMAILCAGE_"):
            raise TypeError("MailCageError code must use the PYMAILCAGE_ prefix")
        if not isinstance(message, str) or not message:
            raise TypeError("MailCageError message must be a non-empty string")
        self.code = code
        self.reason = message
        merged = {}
        if details:
            for key, value in details.items():
                merged[str(key)] = freeze_value(value)
        for key, value in extra.items():
            merged[str(key)] = freeze_value(value)
        self.details = MappingProxyType(merged)
        super().__init__(code, message)

    def __str__(self) -> str:
        return self.code + ": " + self.reason

    def to_dict(self) -> Mapping[str, Any]:
        output = {"name": type(self).__name__, "code": self.code, "reason": self.reason}
        for key, value in self.details.items():
            output[key] = value
        return MappingProxyType(output)


__all__ = ["MailCageError", "ERROR_CODES"] + list(_ERROR_NAMES)
