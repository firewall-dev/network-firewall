"""CLI entry point for the LangChain pull request review agent."""
from __future__ import annotations

import argparse
import os
import sys

from .config import env_bool, has_llm_credentials, resolve_model_name
from .formatting import prepare_review, render_review_body, review_event
from .github import GitHubClient, GitHubError
from .repo import RepoContext, RepoError
from .schema import effective_verdict, is_blocking


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="python -m review_agent",
        description="Review a pull request with a LangChain agent and post feedback to GitHub.",
    )
    parser.add_argument(
        "--repo-root",
        default=".",
        help="Path to the git checkout containing the pull request head (default: .)",
    )
    parser.add_argument(
        "--base",
        default=None,
        help="Base git revision (default: BASE_SHA or GITHUB_BASE_SHA env)",
    )
    parser.add_argument(
        "--head",
        default=None,
        help="Head git revision (default: HEAD_SHA env or HEAD)",
    )
    parser.add_argument(
        "--repo",
        default=None,
        help="GitHub repository owner/name (default: GITHUB_REPOSITORY env)",
    )
    parser.add_argument(
        "--pr-number",
        type=int,
        default=None,
        help="Pull request number (default: PR_NUMBER env)",
    )
    parser.add_argument("--title", default="", help="Pull request title override")
    parser.add_argument("--description", default="", help="Pull request description override")
    parser.add_argument(
        "--model",
        default=None,
        help="LangChain model string, e.g. openai:gpt-4o-mini (default: AI_REVIEW_MODEL)",
    )
    parser.add_argument(
        "--max-diff-chars",
        type=int,
        default=None,
        help="Maximum diff characters embedded in the initial prompt",
    )
    parser.add_argument(
        "--auto-approve",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Submit an APPROVE review when no blocking issues are found",
    )
    parser.add_argument(
        "--blocking",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Exit non-zero when the review requests changes (default: true)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print the review and inline comments instead of posting to GitHub",
    )
    return parser.parse_args(argv)


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def _parse_pr_number(value: int | None) -> int | None:
    if value is not None:
        return value
    raw = os.environ.get("PR_NUMBER", "").strip()
    if not raw:
        return None
    try:
        return int(raw)
    except ValueError:
        return None


def _write_step_summary(markdown: str) -> None:
    path = os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
    if not path:
        return
    try:
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(markdown.rstrip() + "\n")
    except OSError as error:
        print(f"warning: unable to write step summary: {error}", file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    base = args.base or os.environ.get("BASE_SHA") or os.environ.get("GITHUB_BASE_SHA")
    head = args.head or os.environ.get("HEAD_SHA") or "HEAD"
    if not base:
        print("error: --base or BASE_SHA is required", file=sys.stderr)
        return 2

    model_name = resolve_model_name(args.model)
    if not has_llm_credentials(model_name):
        message = (
            f"AI review skipped: no API key configured for model '{model_name}'. "
            "Set the AI_REVIEW_API_KEY repository secret (or the provider API key env var)."
        )
        if args.dry_run:
            print(f"error: {message}", file=sys.stderr)
            return 2
        print(message)
        _write_step_summary("### AI Code Review\n\n" + message + "\n")
        return 0

    try:
        ctx = RepoContext(args.repo_root, base, head)
    except RepoError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2

    repository = (args.repo or os.environ.get("GITHUB_REPOSITORY", "")).strip()
    pr_number = _parse_pr_number(args.pr_number)
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    client: GitHubClient | None = None
    if not args.dry_run:
        if not token:
            print("error: GITHUB_TOKEN is required unless --dry-run is set", file=sys.stderr)
            return 2
        if not repository:
            print("error: --repo or GITHUB_REPOSITORY is required", file=sys.stderr)
            return 2
        if not pr_number:
            print("error: --pr-number or PR_NUMBER is required", file=sys.stderr)
            return 2
        try:
            client = GitHubClient(repository, token)
        except GitHubError as error:
            print(f"error: {error}", file=sys.stderr)
            return 2

    pr_meta: dict = {
        "title": args.title,
        "body": args.description,
        "author": "",
        "number": pr_number or 0,
    }
    if client is not None and pr_number is not None:
        try:
            pr_meta.update(client.pull_request_metadata(pr_number))
        except GitHubError as error:
            print(f"warning: unable to fetch pull request metadata: {error}", file=sys.stderr)
        if args.title:
            pr_meta["title"] = args.title
        if args.description:
            pr_meta["body"] = args.description
        pr_meta["number"] = pr_number

    try:
        from .agent import ReviewAgentError, run_review
    except ImportError as error:
        print(
            "error: review agent dependencies are missing "
            f"({error}). Install requirements-review.txt.",
            file=sys.stderr,
        )
        return 2

    try:
        review = run_review(
            ctx,
            pr_meta,
            model_name=model_name,
            max_diff_chars=args.max_diff_chars
            or _env_int("AI_REVIEW_MAX_DIFF_CHARS", 60_000),
        )
    except ReviewAgentError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2

    prepared = prepare_review(
        review,
        ctx.changed_file_paths(),
        ctx.changed_new_lines(),
    )
    body = render_review_body(review, prepared, pr_meta)
    auto_approve = (
        args.auto_approve
        if args.auto_approve is not None
        else env_bool("AI_REVIEW_AUTO_APPROVE", False)
    )
    event = review_event(review, auto_approve=auto_approve)
    blocking = is_blocking(review)
    blocking_enabled = (
        args.blocking if args.blocking is not None else env_bool("AI_REVIEW_BLOCKING", True)
    )

    if args.dry_run:
        print(body)
        if prepared.comments:
            print("\n--- Inline comments ---")
            for comment in prepared.comments:
                print(f"\n[{comment['path']}:{comment['line']}]\n{comment['body']}")
        print(
            f"\n[dry-run] verdict={effective_verdict(review)} event={event} "
            f"findings={len(review.findings)} inline={len(prepared.comments)}"
        )
        return 0

    assert client is not None and pr_number is not None
    try:
        result = client.submit_review(
            pr_number,
            body,
            event=event,
            comments=prepared.comments,
        )
    except GitHubError as error:
        print(f"error: failed to post review: {error}", file=sys.stderr)
        return 2

    if result.fallback_reason:
        print(
            f"Posted {result.kind} on {repository}#{pr_number} after fallback "
            f"({result.fallback_reason})"
        )
    else:
        print(
            f"Posted {result.kind} on {repository}#{pr_number} "
            f"(event={event}, verdict={effective_verdict(review)}, "
            f"findings={len(review.findings)}, inline={len(prepared.comments)})"
        )
    _write_step_summary(body + "\n")

    if blocking and blocking_enabled:
        print(
            "Blocking merge: the AI review requested changes. "
            "Address the findings or document why they are not applicable.",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
