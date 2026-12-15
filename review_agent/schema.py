"""Structured review result models and parsing helpers (stdlib only)."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any
import json
import re

SEVERITIES = ("critical", "high", "medium", "low", "info")
VERDICTS = ("APPROVE", "REQUEST_CHANGES", "COMMENT")
BLOCKING_SEVERITIES = ("critical", "high")

_SEVERITY_ALIASES = {
    "blocker": "critical",
    "fatal": "critical",
    "error": "high",
    "major": "high",
    "warning": "medium",
    "moderate": "medium",
    "minor": "low",
    "trivial": "info",
    "nit": "info",
}
_VERDICT_ALIASES = {
    "APPROVED": "APPROVE",
    "LGTM": "APPROVE",
    "REQUESTED_CHANGES": "REQUEST_CHANGES",
    "REQUEST_CHANGE": "REQUEST_CHANGES",
    "CHANGES_REQUESTED": "REQUEST_CHANGES",
    "COMMENTS": "COMMENT",
}


@dataclass
class Finding:
    """One actionable review finding."""

    severity: str
    title: str
    comment: str
    category: str = "general"
    file: str = ""
    line: int | None = None
    suggestion: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "severity": self.severity,
            "category": self.category,
            "file": self.file,
            "line": self.line,
            "title": self.title,
            "comment": self.comment,
            "suggestion": self.suggestion,
        }


@dataclass
class Review:
    """The aggregated review returned by the agent."""

    verdict: str
    summary: str
    findings: list[Finding] = field(default_factory=list)
    suggested_tests: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict,
            "summary": self.summary,
            "findings": [finding.to_dict() for finding in self.findings],
            "suggested_tests": list(self.suggested_tests),
        }


def normalize_severity(value: Any) -> str:
    severity = str(value or "").strip().lower()
    severity = _SEVERITY_ALIASES.get(severity, severity)
    return severity if severity in SEVERITIES else "info"


def normalize_verdict(value: Any) -> str:
    verdict = str(value or "").strip().upper().replace(" ", "_").replace("-", "_")
    verdict = _VERDICT_ALIASES.get(verdict, verdict)
    return verdict if verdict in VERDICTS else "COMMENT"


def normalize_review_path(value: Any) -> str:
    path = str(value or "").strip().replace("\\", "/")
    while path.startswith("./"):
        path = path[2:]
    return path


def _normalize_line(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value > 0 else None
    if isinstance(value, str) and value.strip().lstrip("+-").isdigit():
        parsed = int(value.strip())
        return parsed if parsed > 0 else None
    return None


def parse_review_payload(payload: Any) -> Review:
    """Validate and normalize a dict/Pydantic review payload."""
    if hasattr(payload, "model_dump") and callable(payload.model_dump):
        payload = payload.model_dump()
    if not isinstance(payload, dict):
        raise ValueError("Review output must be a JSON object")

    verdict = normalize_verdict(payload.get("verdict"))
    summary = str(payload.get("summary") or "").strip() or "No summary provided."

    raw_findings = payload.get("findings")
    if raw_findings is None:
        raw_findings = []
    if isinstance(raw_findings, dict):
        raw_findings = [raw_findings]
    if not isinstance(raw_findings, list):
        raise ValueError("Review findings must be a list")

    findings: list[Finding] = []
    for raw in raw_findings:
        if hasattr(raw, "model_dump") and callable(raw.model_dump):
            raw = raw.model_dump()
        if not isinstance(raw, dict):
            raise ValueError("Each finding must be an object")
        comment = str(raw.get("comment") or "").strip()
        title = str(raw.get("title") or "").strip()
        if not title:
            title = comment.splitlines()[0][:100] if comment else "Review finding"
        if not comment:
            comment = title
        findings.append(
            Finding(
                severity=normalize_severity(raw.get("severity")),
                category=str(raw.get("category") or "general").strip().lower() or "general",
                file=normalize_review_path(raw.get("file")),
                line=_normalize_line(raw.get("line")),
                title=title,
                comment=comment,
                suggestion=str(raw.get("suggestion") or "").strip(),
            )
        )

    raw_tests = payload.get("suggested_tests") or []
    if isinstance(raw_tests, str):
        raw_tests = [raw_tests]
    if not isinstance(raw_tests, list):
        raise ValueError("suggested_tests must be a list")
    suggested_tests = [str(item).strip() for item in raw_tests if str(item).strip()]

    return Review(
        verdict=verdict,
        summary=summary,
        findings=findings,
        suggested_tests=suggested_tests,
    )


def extract_json_object(text: str) -> dict[str, Any]:
    """Extract a JSON object from plain text or a fenced code block."""
    if not isinstance(text, str) or not text.strip():
        raise ValueError("Model response was empty")
    candidate = text.strip()
    fence = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", candidate, flags=re.DOTALL)
    if fence:
        candidate = fence.group(1)
    try:
        parsed = json.loads(candidate)
    except json.JSONDecodeError:
        start = candidate.find("{")
        end = candidate.rfind("}")
        if start == -1 or end <= start:
            raise ValueError("No JSON object found in model response") from None
        try:
            parsed = json.loads(candidate[start : end + 1])
        except json.JSONDecodeError as error:
            raise ValueError(f"Invalid JSON in model response: {error}") from error
    if not isinstance(parsed, dict):
        raise ValueError("Model response JSON must be an object")
    return parsed


def is_blocking(review: Review) -> bool:
    """Any explicit request for changes or high-severity finding blocks the PR."""
    if review.verdict == "REQUEST_CHANGES":
        return True
    return any(finding.severity in BLOCKING_SEVERITIES for finding in review.findings)


def effective_verdict(review: Review) -> str:
    if is_blocking(review):
        return "REQUEST_CHANGES"
    return review.verdict
