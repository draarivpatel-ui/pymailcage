"""Internal immutable conversion helpers."""

from __future__ import annotations

from types import MappingProxyType
from typing import Any, Mapping


def freeze_value(value: Any, depth: int = 0) -> Any:
    """Return an immutable, deterministic representation of a small value."""
    if depth > 16:
        return "<nested>"
    if value is None or isinstance(value, (str, bytes, bool, int, float)):
        return value
    if isinstance(value, Mapping):
        items = []
        for key in sorted(value.keys(), key=lambda item: str(item)):
            items.append((str(key), freeze_value(value[key], depth + 1)))
        return tuple(items)
    if isinstance(value, (list, tuple)):
        return tuple(freeze_value(item, depth + 1) for item in value)
    if isinstance(value, (set, frozenset)):
        return tuple(sorted(freeze_value(item, depth + 1) for item in value))
    return "<" + type(value).__name__ + ">"


def immutable_mapping(mapping: Mapping[str, Any]) -> Mapping[str, Any]:
    """Copy a small mapping into a read-only mapping with immutable values."""
    return MappingProxyType({str(key): freeze_value(value) for key, value in mapping.items()})
