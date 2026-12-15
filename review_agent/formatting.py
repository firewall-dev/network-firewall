"""Markdown rendering and GitHub review payload preparation (stdlib only)."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable

from .schema import (
    Finding,
    Review,
    effective_verdict,
    is_blocking,
    normalize_review_path,
)

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
MAX_BODY_CHARS = 60_000
MAX_INLINE_CHARS = 60_000


@dataclass
class PreparedReview:
    comments: list[dict] = field(default_factory=list)
    inline_findings: list[Finding] = field(default_factory=list)
    body_findings: list[Finding] = field(default_factory=list)


def sort_findings(findings: Iterable[Finding]) -> list[Finding]:
    return sorted(
        findings,
        key=lambda finding: SEVERITY_ORDER.get(finding.severity, len(SEVERITY_ORDER)),
    )


def prepare_review(
    review: Review,
    changed_paths: set[str],
    changed_lines: dict[str, set[int]],
) -> PreparedReview:
    """Anchor findings to changed lines when possible; others go in the body."""
    grouped: dict[tuple[str, int], list[Finding]] = {}
    body_findings: list[Finding] = []
    for finding in sort_findings(review.findings):
        path = normalize_review_path(finding.file)
        line = finding.line
        if path in changed_paths and line is not None and line in changed_lines.get(path, set()):
            grouped.setdefault((path, line), []).append(finding)
        else:
            body_findings.append(finding)

    comments: list[dict] = []
    inline_findings: list[Finding] = []
    for (path, line), findings in grouped.items():
        comments.append(
            {
                "path": path,
                "line": line,
                "side": "RIGHT",
                "body": render_inline_comment(findings),
            }
        )
        inline_findings.extend(findings)
    return PreparedReview(
        comments=comments,
        inline_findings=inline_findings,
        body_findings=body_findings,
    )


def render_inline_comment(findings: list[Finding]) -> str:
    blocks = []
    for finding in findings:
        lines = [f"**{finding.severity.upper()} · {finding.category} — {finding.title}**", ""]
        lines.append(_clip(finding.comment, 4_000))
        if finding.suggestion:
            lines.extend(["", f"**Suggested fix:** {_clip(finding.suggestion, 2_000)}"])
        blocks.append("\n".join(lines))
    return _clip("\n\n---\n\n".join(blocks), MAX_INLINE_CHARS)


def render_review_body(
    review: Review,
    prepared: PreparedReview,
    pr_meta: dict | None = None,
) -> str:
    pr_meta = pr_meta or {}
    verdict = effective_verdict(review)
    verdict_label = {
        "REQUEST_CHANGES": "Changes requested",
        "APPROVE": "Approved — no blocking issues found",
        "COMMENT": "Comment — no blocking issues found",
    }.get(verdict, verdict)
    parts: list[str] = ["## AI Code Review", "", f"**Verdict:** {verdict_label}", ""]

    title = str(pr_meta.get("title") or "").strip()
    if title:
        parts.extend([f"**Pull request:** {_clip(title, 200)}", ""])

    parts.extend([_clip(review.summary, 6_000), ""])

    if is_blocking(review):
        parts.extend(
            [
                "> This review requests changes before merging. "
                "Address critical/high findings or explain why they are not applicable.",
                "",
            ]
        )

    if review.findings:
        parts.extend(
            [
                "### Findings",
                "",
                "| Severity | Location | Category | Finding |",
                "| --- | --- | --- | --- |",
            ]
        )
        for finding in sort_findings(review.findings):
            location = _finding_location(finding)
            parts.append(
                "| {severity} | {location} | {category} | {title} |".format(
                    severity=_escape_cell(finding.severity.upper()),
                    location=_escape_cell(location),
                    category=_escape_cell(finding.category),
                    title=_escape_cell(_clip(finding.title, 180)),
                )
            )
        parts.append("")
        if prepared.comments:
            parts.append(
                f"{len(prepared.inline_findings)} finding(s) were posted as inline "
                f"comment(s) on {len(prepared.comments)} changed line(s)."
            )
            parts.append("")
    else:
        parts.extend(["No issues found in this change.", ""])

    if prepared.body_findings:
        parts.extend(["### Additional findings", ""])
        for finding in prepared.body_findings:
            parts.append(
                f"#### {finding.severity.upper()} · {finding.category} — {finding.title}"
            )
            parts.append(f"Location: `{_finding_location(finding)}`")
            parts.append("")
            parts.append(_clip(finding.comment, 4_000))
            if finding.suggestion:
                parts.extend(["", f"**Suggested fix:** {_clip(finding.suggestion, 2_000)}"])
            parts.append("")

    if review.suggested_tests:
        parts.extend(["### Suggested tests", ""])
        for test in review.suggested_tests[:20]:
            parts.append(f"- {_clip(test, 500)}")
        parts.append("")

    parts.extend(
        [
            "---",
            "<sub>Automated review generated by the KIRA LangChain review agent. "
            "Verify findings before applying changes.</sub>",
        ]
    )
    return _clip("\n".join(parts), MAX_BODY_CHARS)


def review_event(review: Review, auto_approve: bool = False) -> str:
    """Map the review verdict to a GitHub review event."""
    verdict = effective_verdict(review)
    if verdict == "REQUEST_CHANGES":
        return "REQUEST_CHANGES"
    if verdict == "APPROVE" and auto_approve:
        return "APPROVE"
    return "COMMENT"


def _finding_location(finding: Finding) -> str:
    path = normalize_review_path(finding.file)
    if path and finding.line is not None:
        return f"{path}:{finding.line}"
    if path:
        return path
    return "general"


def _escape_cell(value: str) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")


def _clip(text: str, limit: int) -> str:
    text = str(text)
    if len(text) <= limit:
        return text
    if limit <= 3:
        return text[:limit]
    return text[: limit - 3] + "..."
