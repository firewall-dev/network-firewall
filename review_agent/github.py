"""Minimal GitHub REST client for reading PR metadata and posting reviews."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen
import json
import os

DEFAULT_API_URL = "https://api.github.com"
RETRYABLE_STATUSES = (403, 404, 422)


class GitHubError(RuntimeError):
    """Raised when a GitHub API request fails."""

    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


@dataclass
class PostResult:
    kind: str
    response: dict[str, Any] = field(default_factory=dict)
    fallback_reason: str | None = None


class GitHubClient:
    def __init__(
        self,
        repository: str,
        token: str,
        api_url: str | None = None,
        timeout: int = 30,
    ):
        if not repository or "/" not in repository:
            raise GitHubError("Repository must be in owner/name format")
        if not token:
            raise GitHubError("A GitHub token is required")
        self.repository = repository.strip("/")
        self.token = token
        self.api_url = (
            api_url or os.environ.get("GITHUB_API_URL") or DEFAULT_API_URL
        ).rstrip("/")
        self.timeout = timeout

    def request(self, method: str, path: str, payload: dict | None = None) -> dict:
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {self.token}",
            "User-Agent": "kira-review-agent/1.0",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if data is not None:
            headers["Content-Type"] = "application/json"
        request = Request(self.api_url + path, data=data, method=method, headers=headers)
        try:
            with urlopen(request, timeout=self.timeout) as response:
                body = response.read().decode("utf-8")
                status = getattr(response, "status", 200)
        except HTTPError as error:
            try:
                detail = error.read().decode("utf-8", errors="replace")[:500]
            except Exception:
                detail = ""
            raise GitHubError(
                f"GitHub API {method} {path} failed with HTTP {error.code}: {detail}",
                status=error.code,
            ) from error
        except URLError as error:
            raise GitHubError(f"GitHub API {method} {path} failed: {error.reason}") from error
        if not body.strip():
            return {"status": status}
        try:
            parsed = json.loads(body)
        except json.JSONDecodeError as error:
            raise GitHubError(f"GitHub API returned invalid JSON for {path}: {error}") from error
        if not isinstance(parsed, dict):
            return {"data": parsed}
        return parsed

    def get_pull_request(self, number: int) -> dict:
        return self.request("GET", f"/repos/{self.repository}/pulls/{number}")

    def post_review(
        self,
        number: int,
        body: str,
        event: str = "COMMENT",
        comments: list[dict] | None = None,
    ) -> dict:
        payload: dict[str, Any] = {"body": body, "event": event}
        if comments:
            payload["comments"] = comments
        return self.request(
            "POST", f"/repos/{self.repository}/pulls/{number}/reviews", payload
        )

    def post_issue_comment(self, number: int, body: str) -> dict:
        return self.request(
            "POST",
            f"/repos/{self.repository}/issues/{number}/comments",
            {"body": body},
        )

    def submit_review(
        self,
        number: int,
        body: str,
        event: str = "COMMENT",
        comments: list[dict] | None = None,
    ) -> PostResult:
        """Post a review, falling back to simpler forms if GitHub rejects it."""
        comments = comments or []
        attempts: list[tuple[str, str, list[dict] | None]] = []
        if comments:
            attempts.append(("review", event, comments))
            attempts.append(("review", event, None))
        else:
            attempts.append(("review", event, None))
        if event != "COMMENT":
            attempts.append(("review", "COMMENT", None))
        attempts.append(("issue_comment", "COMMENT", None))

        errors: list[str] = []
        for kind, attempt_event, attempt_comments in attempts:
            try:
                if kind == "review":
                    response = self.post_review(
                        number, body, attempt_event, attempt_comments
                    )
                else:
                    response = self.post_issue_comment(number, body)
            except GitHubError as error:
                if error.status not in RETRYABLE_STATUSES:
                    raise
                label = "inline comments" if attempt_comments else f"{kind} event {attempt_event}"
                errors.append(f"{label}: {error}")
                continue
            reason = "; ".join(errors) if errors else None
            return PostResult(kind=kind, response=response, fallback_reason=reason)
        raise GitHubError(errors[-1] if errors else "Unable to post review")

    def pull_request_metadata(self, number: int) -> dict:
        data = self.get_pull_request(number)
        user = data.get("user") if isinstance(data.get("user"), dict) else {}
        return {
            "title": str(data.get("title") or ""),
            "body": str(data.get("body") or ""),
            "author": str(user.get("login") or ""),
            "number": number,
            "html_url": str(data.get("html_url") or ""),
            "draft": bool(data.get("draft")),
        }
