"""pymailcage public API.

The package is deterministic, offline, zero-dependency, and bounded. Audit
APIs return immutable reports; strict parsers and encoders raise
MailCageError with stable PYMAILCAGE_* codes.
"""

from .addresses import ParsedAddress, inspect_email_address, normalize_email_address, parse_email_address, validate_email_address
from .dkim import audit_dkim_record
from .dmarc import audit_dmarc_record
from .errors import ERROR_CODES, MailCageError
from .errors import *  # re-export stable error code constants
from .headers import audit_headers, encode_header_word, sanitize_header_value, validate_header_name
from .mime import sanitize_content_disposition_filename, validate_mime_boundary
from .policy import DEFAULT_POLICY, MailPolicy
from .spf import audit_spf_record
from .types import AuditReport, Finding

__version__ = "1.0.0"

__all__ = [
    "__version__",
    "ERROR_CODES",
    "MailCageError",
    "MailPolicy",
    "DEFAULT_POLICY",
    "Finding",
    "AuditReport",
    "ParsedAddress",
    "sanitize_header_value",
    "encode_header_word",
    "validate_header_name",
    "audit_headers",
    "inspect_email_address",
    "validate_email_address",
    "parse_email_address",
    "normalize_email_address",
    "validate_mime_boundary",
    "sanitize_content_disposition_filename",
    "audit_spf_record",
    "audit_dmarc_record",
    "audit_dkim_record",
] + list(ERROR_CODES)
