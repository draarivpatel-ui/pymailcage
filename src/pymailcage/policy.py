"""Immutable policy object shared by every pymailcage audit."""

from __future__ import annotations

from typing import Any, Dict, Mapping, Optional, Tuple

from .errors import INVALID_OPTIONS, MailCageError

_INTEGER_FIELDS = (
    "max_findings",
    "max_input_bytes",
    "max_header_count",
    "max_header_name_length",
    "max_header_value_bytes",
    "max_total_header_bytes",
    "max_address_input_bytes",
    "max_display_name_bytes",
    "max_mime_boundary_length",
    "max_filename_bytes",
    "spf_max_lookups",
    "max_record_length",
    "max_record_terms",
    "max_encoded_word_length",
)
_BOOLEAN_FIELDS = (
    "strict",
    "require_angle_brackets",
    "allow_display_name",
    "allow_unicode_domain",
    "allow_punycode",
    "reject_mixed_script",
    "reject_confusable_script",
    "reject_display_name_spoofing",
)
_FIELDS = _INTEGER_FIELDS + _BOOLEAN_FIELDS
_DEFAULTS = {
    "strict": False,
    "max_findings": 256,
    "max_input_bytes": 4096,
    "max_header_count": 100,
    "max_header_name_length": 128,
    "max_header_value_bytes": 2048,
    "max_total_header_bytes": 16384,
    "max_address_input_bytes": 1024,
    "max_display_name_bytes": 256,
    "require_angle_brackets": False,
    "allow_display_name": True,
    "allow_unicode_domain": True,
    "allow_punycode": True,
    "reject_mixed_script": True,
    "reject_confusable_script": False,
    "reject_display_name_spoofing": True,
    "max_mime_boundary_length": 70,
    "max_filename_bytes": 100,
    "spf_max_lookups": 10,
    "max_record_length": 4096,
    "max_record_terms": 128,
    "max_encoded_word_length": 75,
}


class MailPolicy(tuple):
    """Tuple-backed immutable policy.

    Because instances are tuples without instance attribute storage, neither
    normal assignment nor direct ``object.__setattr__`` can alter a policy.
    """

    __slots__ = ()
    fields = _FIELDS

    def __new__(cls, **overrides: Any) -> "MailPolicy":
        unknown = sorted(set(overrides) - set(_FIELDS))
        if unknown:
            raise MailCageError(INVALID_OPTIONS, "unknown policy option", {"value": unknown[0]})
        values = []
        for field in _FIELDS:
            value = overrides.get(field, _DEFAULTS[field])
            if field in _BOOLEAN_FIELDS:
                if type(value) is not bool:
                    raise MailCageError(INVALID_OPTIONS, "boolean policy option must be true or false", {"value": field})
            else:
                if type(value) is not int or value < 0:
                    raise MailCageError(INVALID_OPTIONS, "integer policy option must be a nonnegative integer", {"value": field})
                if field == "max_findings" and value < 1:
                    raise MailCageError(INVALID_OPTIONS, "max_findings must be at least one", {"value": field})
            values.append(value)
        return tuple.__new__(cls, tuple(values))

    def __getattr__(self, name: str) -> Any:
        if name in _FIELDS:
            return self[_FIELDS.index(name)]
        raise AttributeError(name)

    def __setattr__(self, name: str, value: Any) -> None:
        raise AttributeError("MailPolicy is immutable")

    def __delattr__(self, name: str) -> None:
        raise AttributeError("MailPolicy is immutable")

    def replace(self, **overrides: Any) -> "MailPolicy":
        values = self.as_dict()
        values.update(overrides)
        return MailPolicy(**values)

    def as_dict(self) -> Dict[str, Any]:
        return {field: self[_FIELDS.index(field)] for field in _FIELDS}

    def __repr__(self) -> str:
        body = ", ".join(field + "=" + repr(self[_FIELDS.index(field)]) for field in _FIELDS)
        return "MailPolicy(" + body + ")"


DEFAULT_POLICY = MailPolicy()


def normalize_policy(policy: Optional[Any] = None) -> MailPolicy:
    """Return an immutable policy from None, a MailPolicy, or a mapping."""
    if policy is None:
        return DEFAULT_POLICY
    if isinstance(policy, MailPolicy):
        return policy
    if isinstance(policy, Mapping):
        try:
            return MailPolicy(**dict(policy))
        except TypeError as exc:
            raise MailCageError(INVALID_OPTIONS, "policy mapping could not be converted") from exc
    raise MailCageError(INVALID_OPTIONS, "policy must be a MailPolicy, a mapping, or None", {"actual": type(policy).__name__})
