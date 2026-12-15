"""LangChain review agent: tools, model wiring, and structured review output."""
from __future__ import annotations

from pathlib import Path
from typing import Any, Literal
import os

from pydantic import BaseModel, Field
from langchain.agents import create_agent
from langchain.agents.middleware import ModelCallLimitMiddleware
from langchain.agents.structured_output import ToolStrategy
from langchain.chat_models import init_chat_model
from langchain_core.tools import tool

from .config import (
    PROVIDER_KEY_ENVS,
    provider_from_model,
    resolve_model_name,
)
from .repo import RepoContext, RepoError
from .schema import Review, extract_json_object, parse_review_payload

DEFAULT_MAX_DIFF_CHARS = 60_000
MAX_AGENT_MODEL_CALLS = 15
RECURSION_LIMIT = 60
GUIDELINES_PATH = Path(__file__).with_name("guidelines.md")


class ReviewAgentError(RuntimeError):
    """Raised when the review agent cannot produce a valid review."""


class AgentFinding(BaseModel):
    severity: Literal["critical", "high", "medium", "low", "info"] = Field(
        description="Impact of the issue; use critical/high only for real blockers."
    )
    category: str = Field(
        default="general",
        description="Short category such as bug, regression, security, tests, compatibility.",
    )
    file: str = Field(
        default="",
        description="Repository-relative path in the PR head, or empty for a general finding.",
    )
    line: int | None = Field(
        default=None,
        description="1-based line number in the new file version; prefer changed lines.",
    )
    title: str = Field(description="Short one-line title for the finding.")
    comment: str = Field(
        description="Explain the concrete problem, its impact, and the trigger scenario."
    )
    suggestion: str = Field(
        default="",
        description="Concrete suggested code change or fix, when applicable.",
    )


class AgentReview(BaseModel):
    verdict: Literal["APPROVE", "REQUEST_CHANGES", "COMMENT"] = Field(
        description="Overall merge recommendation for this pull request."
    )
    summary: str = Field(
        description="Concise overview of what changed and the key review conclusions."
    )
    findings: list[AgentFinding] = Field(
        default_factory=list,
        description="Actionable findings, most severe first.",
    )
    suggested_tests: list[str] = Field(
        default_factory=list,
        description="Specific missing test cases that should be added.",
    )


def build_model(
    model_name: str | None = None,
    api_key: str | None = None,
    base_url: str | None = None,
    temperature: float | None = None,
) -> Any:
    name = resolve_model_name(model_name)
    provider = provider_from_model(name)
    api_key = api_key if api_key is not None else os.environ.get("AI_REVIEW_API_KEY", "")
    api_key = api_key.strip()
    kwargs: dict[str, Any] = {}
    if api_key:
        env_names = PROVIDER_KEY_ENVS.get(provider)
        if env_names:
            for env_name in env_names:
                os.environ[env_name] = api_key
        else:
            kwargs["api_key"] = api_key

    if temperature is None:
        raw_temperature = os.environ.get("AI_REVIEW_TEMPERATURE", "0").strip()
        if raw_temperature:
            try:
                temperature = float(raw_temperature)
            except ValueError as error:
                raise ReviewAgentError("AI_REVIEW_TEMPERATURE must be a number") from error
        else:
            temperature = None
    if temperature is not None:
        kwargs["temperature"] = temperature
    base_url = base_url if base_url is not None else os.environ.get("AI_REVIEW_BASE_URL", "")
    base_url = base_url.strip()
    if base_url and provider in ("openai", "azure_openai"):
        kwargs["base_url"] = base_url
    try:
        return init_chat_model(name, **kwargs)
    except Exception as error:
        raise ReviewAgentError(f"Unable to initialize model '{name}': {error}") from error


def build_tools(ctx: RepoContext) -> list:
    """Create LangChain tools bound to a read-only RepoContext."""

    @tool
    def list_changed_files() -> str:
        """List every file changed in this pull request with its git status."""
        try:
            files = ctx.changed_files()
        except RepoError as error:
            return f"Error: {error}"
        if not files:
            return "(no changed files)"
        lines = []
        for changed in files:
            entry = f"{changed.status}\t{changed.path}"
            if changed.old_path:
                entry += f" (renamed from {changed.old_path})"
            lines.append(entry)
        return "\n".join(lines)

    @tool
    def get_diff(path: str = "", max_chars: int = 12_000) -> str:
        """Get the unified diff for the pull request, optionally for one file.

        Args:
            path: Optional repository-relative path to limit the diff to one file.
            max_chars: Maximum characters to return (bounded).
        """
        try:
            return ctx.get_diff(path=path, max_chars=max_chars)
        except RepoError as error:
            return f"Error: {error}"

    @tool
    def read_file(path: str, start_line: int = 1, end_line: int = 200) -> str:
        """Read numbered lines from a file in the PR head revision.

        Args:
            path: Repository-relative file path.
            start_line: First line to read (1-based).
            end_line: Last line to read (inclusive, capped at 400 lines per call).
        """
        try:
            return ctx.read_file(path, start_line=start_line, end_line=end_line)
        except RepoError as error:
            return f"Error: {error}"

    @tool
    def read_base_file(path: str, start_line: int = 1, end_line: int = 200) -> str:
        """Read numbered lines from a file at the merge-base (pre-PR) revision.

        Use this to compare old behavior with the new code.

        Args:
            path: Repository-relative file path.
            start_line: First line to read (1-based).
            end_line: Last line to read (inclusive, capped at 400 lines per call).
        """
        try:
            return ctx.read_base_file(path, start_line=start_line, end_line=end_line)
        except RepoError as error:
            return f"Error: {error}"

    @tool
    def search_code(query: str, path: str = "") -> str:
        """Search tracked files in the PR head for a literal string.

        Returns matching lines as path:line:text (bounded output).

        Args:
            query: Literal text to search for (not a regex).
            path: Optional repository-relative file or directory to limit the search.
        """
        try:
            return ctx.search_code(query, path=path)
        except RepoError as error:
            return f"Error: {error}"

    return [list_changed_files, get_diff, read_file, read_base_file, search_code]


def load_system_prompt() -> str:
    guidelines = GUIDELINES_PATH.read_text(encoding="utf-8")
    return (
        "You are the repository owner's automated pull request reviewer. "
        "Use the read-only repository tools to inspect the changed code, surrounding "
        "implementation, callers, and tests. You act on behalf of the repository owner; "
        "your final review is posted publicly.\n\n"
        + guidelines
    )


def build_user_prompt(
    ctx: RepoContext,
    pr_meta: dict[str, Any] | None = None,
    max_diff_chars: int = DEFAULT_MAX_DIFF_CHARS,
) -> str:
    pr_meta = pr_meta or {}
    try:
        changed = ctx.changed_files()
        file_lines = "\n".join(
            f"- {changed_file.status} {changed_file.path}"
            + (f" (renamed from {changed_file.old_path})" if changed_file.old_path else "")
            for changed_file in changed
        ) or "(no files)"
        stat = ctx.diff_stat() or "(no diff stat)"
        diff = ctx.get_diff(max_chars=max_diff_chars)
        revs = ctx.display_revs()
        pr_body = str(pr_meta.get("body") or "").strip()
        if len(pr_body) > 4_000:
            pr_body = pr_body[:3_997] + "..."
        prompt = f"""Review the following pull request for regressions, bugs, security issues, and missing tests.

## Pull request metadata
- Title: {pr_meta.get("title") or "(untitled)"}
- Author: {pr_meta.get("author") or "(unknown)"}
- Base commit: {revs["base"]} (merge base: {revs["merge_base"]})
- Head commit: {revs["head"]}
- Description:
<pr_description>
{pr_body or "(empty)"}
</pr_description>

## Changed files
{file_lines}

## Diff stat
{stat}

## Diff
{diff}

Use the tools to read full files and locate related code or tests when needed. Verify each finding against the repository and reference line numbers in the new file version. Produce your final structured review now."""
        return prompt
    except RepoError as error:
        raise ReviewAgentError(f"Unable to build review prompt: {error}") from error


def _message_text(message: Any) -> str:
    content = getattr(message, "content", "")
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for block in content:
            if isinstance(block, str):
                parts.append(block)
            elif isinstance(block, dict) and isinstance(block.get("text"), str):
                parts.append(block["text"])
        return "\n".join(parts)
    return str(content or "")


def run_review(
    ctx: RepoContext,
    pr_meta: dict[str, Any] | None = None,
    *,
    model_name: str | None = None,
    api_key: str | None = None,
    base_url: str | None = None,
    temperature: float | None = None,
    max_diff_chars: int = DEFAULT_MAX_DIFF_CHARS,
    model: Any = None,
) -> Review:
    """Run the review agent against a repository diff and return a Review."""
    if model is None:
        model = build_model(
            model_name=model_name,
            api_key=api_key,
            base_url=base_url,
            temperature=temperature,
        )
    tools = build_tools(ctx)
    user_prompt = build_user_prompt(ctx, pr_meta, max_diff_chars=max_diff_chars)
    agent = create_agent(
        model=model,
        tools=tools,
        system_prompt=load_system_prompt(),
        response_format=ToolStrategy(AgentReview),
        middleware=[
            ModelCallLimitMiddleware(
                run_limit=MAX_AGENT_MODEL_CALLS,
                exit_behavior="error",
            )
        ],
    )
    try:
        result = agent.invoke(
            {"messages": [{"role": "user", "content": user_prompt}]},
            config={"recursion_limit": RECURSION_LIMIT},
        )
    except Exception as error:
        raise ReviewAgentError(f"Review agent failed: {error}") from error

    structured = result.get("structured_response") if isinstance(result, dict) else None
    if structured is not None:
        try:
            return parse_review_payload(structured)
        except ValueError as error:
            raise ReviewAgentError(f"Review agent returned invalid structure: {error}") from error

    messages = result.get("messages", []) if isinstance(result, dict) else []
    for message in reversed(messages):
        text = _message_text(message).strip()
        if not text:
            continue
        try:
            return parse_review_payload(extract_json_object(text))
        except ValueError:
            continue
    raise ReviewAgentError("Review agent did not return a structured review")
