"""Immutable finding and audit report primitives."""

from __future__ import annotations

from typing import Any, Mapping, NamedTuple, Optional, Tuple

from ._freeze import immutable_mapping
from .errors import RESOURCE_LIMIT

_SEVERITY_RANK = {"critical": 4, "error": 3, "warning": 2, "info": 1}


class Finding(NamedTuple):
    """One immutable audit finding."""

    code: str
    severity: str
    message: str
    details: Mapping[str, Any]


class AuditReport(NamedTuple):
    """Immutable result returned by non-throwing audit and validation APIs."""

    kind: str
    valid: bool
    safe: bool
    risk: str
    score: int
    findings: Tuple[Finding, ...]
    stats: Mapping[str, Any]
    code: Optional[str] = None
    normalized: Optional[str] = None
    parsed: Any = None


def make_finding(code: str, severity: str, message: str, details: Optional[Mapping[str, Any]] = None) -> Finding:
    """Build a frozen finding after validating internal severity metadata."""
    if severity not in _SEVERITY_RANK:
        raise TypeError("unknown finding severity")
    return Finding(str(code), severity, str(message), immutable_mapping(details or {}))


def severity_rank(severity: str) -> int:
    return _SEVERITY_RANK.get(severity, 0)


def limited_findings(findings: Tuple[Finding, ...], max_findings: int) -> Tuple[Finding, ...]:
    """Bound findings while preserving one explicit truncation finding."""
    if len(findings) <= max_findings:
        return tuple(findings)
    if max_findings <= 0:
        return (make_finding(
            RESOURCE_LIMIT,
            "error",
            "finding limit exceeded",
            {"limit": max_findings, "actual": len(findings)},
        ),)
    keep_count = max(0, max_findings - 1)
    kept = list(findings[:keep_count])
    if max_findings > 0:
        kept.append(make_finding(
            RESOURCE_LIMIT,
            "error",
            "finding limit exceeded",
            {"limit": max_findings, "actual": len(findings)},
        ))
    return tuple(kept)


def summarize_findings(findings: Tuple[Finding, ...], strict: bool) -> Mapping[str, Any]:
    highest = 0
    errors = 0
    warnings = 0
    infos = 0
    score = 100
    for item in findings:
        rank = severity_rank(item.severity)
        highest = max(highest, rank)
        if rank >= 3:
            errors += 1
        elif rank == 2:
            warnings += 1
        elif rank == 1:
            infos += 1
        if item.severity == "critical":
            score -= 40
        elif item.severity == "error":
            score -= 25
        elif item.severity == "warning":
            score -= 10
        else:
            score -= 2
    score = max(0, score)
    if highest >= 4:
        risk = "critical"
    elif highest == 3:
        risk = "high"
    elif highest == 2:
        risk = "medium"
    elif highest == 1:
        risk = "low"
    else:
        risk = "safe"
    return immutable_mapping({
        "risk": risk,
        "score": score,
        "errors": errors,
        "warnings": warnings,
        "infos": infos,
        "safe": errors == 0 and (not strict or warnings == 0),
    })


def finalize_report(
    kind: str,
    findings: Tuple[Finding, ...],
    policy: Any,
    *,
    stats: Optional[Mapping[str, Any]] = None,
    normalized: Optional[str] = None,
    parsed: Any = None,
) -> AuditReport:
    """Create a frozen report using the immutable policy strictness setting."""
    bounded = limited_findings(tuple(findings), int(policy.max_findings))
    summary = summarize_findings(bounded, bool(policy.strict))
    errors = int(summary["errors"])
    return AuditReport(
        kind=str(kind),
        valid=errors == 0,
        safe=bool(summary["safe"]),
        risk=str(summary["risk"]),
        score=int(summary["score"]),
        findings=bounded,
        stats=immutable_mapping(stats or {}),
        code=bounded[0].code if bounded else None,
        normalized=normalized,
        parsed=parsed,
    )
