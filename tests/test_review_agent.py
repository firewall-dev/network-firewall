import contextlib
import importlib.util
import io
import json
import os
import subprocess
import tempfile
import unittest
from email.message import Message
from pathlib import Path
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError, URLError

from review_agent.config import (
    env_bool,
    has_llm_credentials,
    resolve_model_name,
)
from review_agent.formatting import (
    prepare_review,
    render_inline_comment,
    render_review_body,
    review_event,
)
from review_agent.github import GitHubClient, GitHubError, PostResult
from review_agent.repo import RepoContext, RepoError, normalize_repo_path
from review_agent.schema import (
    Finding,
    Review,
    effective_verdict,
    extract_json_object,
    is_blocking,
    parse_review_payload,
)

HAS_LANGCHAIN = importlib.util.find_spec("langchain") is not None


class TempGitRepo:
    def __init__(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tempdir.name)
        self.git("init", "-q")
        self.git("config", "user.email", "review-test@example.com")
        self.git("config", "user.name", "Review Test")

    def git(self, *args):
        return subprocess.run(
            ["git", "-C", str(self.root), *args],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()

    def write(self, relative_path, content):
        path = self.root / relative_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    def commit(self, message):
        self.git("add", "-A")
        self.git("commit", "-qm", message)
        return self.git("rev-parse", "HEAD")

    def cleanup(self):
        self.tempdir.cleanup()


class SchemaTests(unittest.TestCase):
    def test_parse_review_normalizes_values(self):
        review = parse_review_payload(
            {
                "verdict": "requested-changes",
                "summary": "  Found a regression. ",
                "findings": [
                    {
                        "severity": "MAJOR",
                        "category": " Regression ",
                        "file": "./server.py",
                        "line": "12",
                        "title": "",
                        "comment": "Line one\nLine two",
                        "suggestion": "  fix it  ",
                    }
                ],
                "suggested_tests": "add a test for empty input",
            }
        )
        self.assertEqual(review.verdict, "REQUEST_CHANGES")
        self.assertEqual(review.summary, "Found a regression.")
        self.assertEqual(len(review.findings), 1)
        finding = review.findings[0]
        self.assertEqual(finding.severity, "high")
        self.assertEqual(finding.category, "regression")
        self.assertEqual(finding.file, "server.py")
        self.assertEqual(finding.line, 12)
        self.assertEqual(finding.title, "Line one")
        self.assertEqual(finding.suggestion, "fix it")
        self.assertEqual(review.suggested_tests, ["add a test for empty input"])

    def test_parse_review_rejects_invalid_shapes(self):
        with self.assertRaises(ValueError):
            parse_review_payload(["not", "an", "object"])
        with self.assertRaises(ValueError):
            parse_review_payload({"verdict": "APPROVE", "findings": "nope"})
        with self.assertRaises(ValueError):
            parse_review_payload({"verdict": "APPROVE", "findings": ["nope"]})

    def test_parse_review_accepts_pydantic_like_objects(self):
        class Model:
            def model_dump(self):
                return {
                    "verdict": "approve",
                    "summary": "Fine.",
                    "findings": [
                        {
                            "severity": "info",
                            "category": "note",
                            "file": "",
                            "line": None,
                            "title": "Note",
                            "comment": "Just a note.",
                            "suggestion": "",
                        }
                    ],
                    "suggested_tests": [],
                }

        review = parse_review_payload(Model())
        self.assertEqual(review.verdict, "APPROVE")
        self.assertEqual(review.findings[0].severity, "info")

    def test_extract_json_object_handles_fences_and_extra_text(self):
        fenced = 'Here you go:\n```json\n{"verdict": "APPROVE", "summary": "ok"}\n```'
        self.assertEqual(
            extract_json_object(fenced),
            {"verdict": "APPROVE", "summary": "ok"},
        )
        noisy = 'prefix {"verdict": "COMMENT"} suffix'
        self.assertEqual(extract_json_object(noisy), {"verdict": "COMMENT"})
        with self.assertRaises(ValueError):
            extract_json_object("no json here")
        with self.assertRaises(ValueError):
            extract_json_object("")

    def test_blocking_verdict_escalates_for_high_or_critical_findings(self):
        review = Review(
            verdict="APPROVE",
            summary="Looks fine",
            findings=[Finding(severity="high", title="Bug", comment="Broken")],
        )
        self.assertTrue(is_blocking(review))
        self.assertEqual(effective_verdict(review), "REQUEST_CHANGES")

        low = Review(
            verdict="APPROVE",
            summary="Looks fine",
            findings=[Finding(severity="low", title="Nit", comment="Minor")],
        )
        self.assertFalse(is_blocking(low))
        self.assertEqual(effective_verdict(low), "APPROVE")

        requested = Review(verdict="REQUEST_CHANGES", summary="Fix it")
        self.assertTrue(is_blocking(requested))


class FormattingTests(unittest.TestCase):
    def test_prepare_review_anchors_only_changed_lines_and_groups(self):
        review = Review(
            verdict="REQUEST_CHANGES",
            summary="One regression and some notes.",
            findings=[
                Finding(
                    severity="high",
                    category="bug",
                    file="./server.py",
                    line=2,
                    title="Subtracts instead of adds",
                    comment="Calling add(2, 3) now returns -1.",
                    suggestion="Return a + b.",
                ),
                Finding(
                    severity="low",
                    category="tests",
                    file="server.py",
                    line=2,
                    title="Add a test",
                    comment="Cover add().",
                ),
                Finding(
                    severity="medium",
                    category="docs",
                    file="server.py",
                    line=999,
                    title="Wrong line",
                    comment="No such line.",
                ),
                Finding(
                    severity="medium",
                    category="bug",
                    file="not-changed.py",
                    line=4,
                    title="Other file",
                    comment="Unchanged file finding.",
                ),
                Finding(
                    severity="info",
                    category="general",
                    title="General note",
                    comment="No file or line.",
                ),
            ],
            suggested_tests=["test add(2, 3) == 5"],
        )
        prepared = prepare_review(
            review,
            changed_paths={"server.py"},
            changed_lines={"server.py": {2, 5}},
        )
        self.assertEqual(len(prepared.comments), 1)
        comment = prepared.comments[0]
        self.assertEqual(comment["path"], "server.py")
        self.assertEqual(comment["line"], 2)
        self.assertEqual(comment["side"], "RIGHT")
        self.assertIn("Subtracts instead of adds", comment["body"])
        self.assertIn("Add a test", comment["body"])
        self.assertIn("Return a + b.", comment["body"])
        self.assertLess(
            comment["body"].index("Subtracts instead of adds"),
            comment["body"].index("Add a test"),
        )
        self.assertEqual(len(prepared.inline_findings), 2)
        self.assertEqual(len(prepared.body_findings), 3)

        body = render_review_body(review, prepared, {"title": "Change add"})
        self.assertIn("## AI Code Review", body)
        self.assertIn("Changes requested", body)
        self.assertIn("**Pull request:** Change add", body)
        self.assertIn("| HIGH | server.py:2 | bug |", body)
        self.assertIn("### Additional findings", body)
        self.assertIn("Other file", body)
        self.assertIn("General note", body)
        self.assertIn("### Suggested tests", body)
        self.assertIn("- test add(2, 3) == 5", body)
        self.assertIn("Automated review generated", body)

    def test_clean_review_body_and_table_escaping(self):
        review = Review(
            verdict="APPROVE",
            summary="Safe change.",
            findings=[Finding(severity="low", title="A | B", comment="Pipe")],
        )
        prepared = prepare_review(review, changed_paths=set(), changed_lines={})
        body = render_review_body(review, prepared)
        self.assertIn("Approved", body)
        self.assertIn("A \\| B", body)
        clean = Review(verdict="APPROVE", summary="All good.")
        clean_body = render_review_body(
            clean, prepare_review(clean, set(), {})
        )
        self.assertIn("No issues found", clean_body)

    def test_review_event_mapping(self):
        requested = Review(verdict="REQUEST_CHANGES", summary="No")
        approved = Review(verdict="APPROVE", summary="Yes")
        comment = Review(verdict="COMMENT", summary="Maybe")
        self.assertEqual(review_event(requested), "REQUEST_CHANGES")
        self.assertEqual(review_event(approved, auto_approve=False), "COMMENT")
        self.assertEqual(review_event(approved, auto_approve=True), "APPROVE")
        self.assertEqual(review_event(comment), "COMMENT")

    def test_inline_comment_is_bounded(self):
        big = Finding(
            severity="high",
            title="Big",
            comment="x" * 10_000,
            suggestion="y" * 10_000,
        )
        rendered = render_inline_comment([big])
        self.assertLessEqual(len(rendered), 60_000)
        self.assertTrue(rendered.endswith("..."))


class ConfigTests(unittest.TestCase):
    def test_resolve_model_name_defaults_and_prefixing(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(resolve_model_name(), "openai:gpt-4o-mini")
            self.assertEqual(resolve_model_name("gpt-4o"), "openai:gpt-4o")
        with patch.dict(
            os.environ,
            {"AI_REVIEW_MODEL": "anthropic:claude-sonnet-4-5"},
            clear=True,
        ):
            self.assertEqual(resolve_model_name(), "anthropic:claude-sonnet-4-5")
            self.assertEqual(resolve_model_name("openai:gpt-4o"), "openai:gpt-4o")

    def test_has_llm_credentials_checks_provider_env(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertFalse(has_llm_credentials("openai:gpt-4o-mini"))
            self.assertFalse(has_llm_credentials("anthropic:claude"))
            self.assertTrue(has_llm_credentials("ollama:llama3"))
            self.assertTrue(
                has_llm_credentials("openai:gpt-4o-mini", api_key="sk-test")
            )
        with patch.dict(os.environ, {"OPENAI_API_KEY": "sk-test"}, clear=True):
            self.assertTrue(has_llm_credentials("openai:gpt-4o-mini"))
            self.assertFalse(has_llm_credentials("anthropic:claude"))
        with patch.dict(os.environ, {"AI_REVIEW_API_KEY": "sk-test"}, clear=True):
            self.assertTrue(has_llm_credentials("anthropic:claude"))
        with patch.dict(os.environ, {"ANTHROPIC_API_KEY": "sk-test"}, clear=True):
            self.assertTrue(has_llm_credentials("anthropic:claude"))

    def test_env_bool(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertFalse(env_bool("AI_REVIEW_AUTO_APPROVE"))
            self.assertTrue(env_bool("AI_REVIEW_BLOCKING", True))
        with patch.dict(os.environ, {"AI_REVIEW_BLOCKING": "0"}, clear=True):
            self.assertFalse(env_bool("AI_REVIEW_BLOCKING", True))
        with patch.dict(os.environ, {"AI_REVIEW_AUTO_APPROVE": "true"}, clear=True):
            self.assertTrue(env_bool("AI_REVIEW_AUTO_APPROVE"))


class FakeResponse:
    def __init__(self, payload=b"{}", status=200):
        self.payload = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        self.status = status

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self):
        return self.payload


def http_error(status, message):
    body = json.dumps({"message": message}).encode()
    return HTTPError(
        "https://api.github.com/repos/owner/repo",
        status,
        message,
        Message(),
        io.BytesIO(body),
    )


class GitHubClientTests(unittest.TestCase):
    def test_post_review_sets_headers_and_payload(self):
        client = GitHubClient("owner/repo", "tok-123", api_url="https://api.example")
        with patch("review_agent.github.urlopen", return_value=FakeResponse({"id": 5})) as open_mock:
            result = client.post_review(
                7,
                "Review body",
                "REQUEST_CHANGES",
                [{"path": "a.py", "line": 3, "side": "RIGHT", "body": "Fix"}],
            )
        self.assertEqual(result, {"id": 5})
        request = open_mock.call_args.args[0]
        self.assertEqual(
            request.full_url,
            "https://api.example/repos/owner/repo/pulls/7/reviews",
        )
        self.assertEqual(request.get_method(), "POST")
        self.assertEqual(request.get_header("Authorization"), "Bearer tok-123")
        self.assertEqual(request.get_header("Content-type"), "application/json")
        payload = json.loads(request.data)
        self.assertEqual(payload["event"], "REQUEST_CHANGES")
        self.assertEqual(payload["body"], "Review body")
        self.assertEqual(len(payload["comments"]), 1)

    def test_pull_request_metadata(self):
        client = GitHubClient("owner/repo", "tok")
        response = FakeResponse(
            {
                "title": "Add feature",
                "body": "Details",
                "draft": False,
                "html_url": "https://github.com/owner/repo/pull/4",
                "user": {"login": "author"},
            }
        )
        with patch("review_agent.github.urlopen", return_value=response) as open_mock:
            meta = client.pull_request_metadata(4)
        request = open_mock.call_args.args[0]
        self.assertEqual(
            request.full_url,
            "https://api.github.com/repos/owner/repo/pulls/4",
        )
        self.assertEqual(meta["title"], "Add feature")
        self.assertEqual(meta["body"], "Details")
        self.assertEqual(meta["author"], "author")
        self.assertFalse(meta["draft"])

    def test_submit_review_retries_without_inline_comments(self):
        client = GitHubClient("owner/repo", "tok")
        with patch(
            "review_agent.github.urlopen",
            side_effect=[http_error(422, "invalid line"), FakeResponse({"id": 9})],
        ) as open_mock:
            result = client.submit_review(
                3,
                "Body",
                "REQUEST_CHANGES",
                [{"path": "a.py", "line": 1, "side": "RIGHT", "body": "x"}],
            )
        self.assertEqual(result.kind, "review")
        self.assertIn("inline", result.fallback_reason)
        self.assertEqual(open_mock.call_count, 2)
        second_payload = json.loads(open_mock.call_args_list[1].args[0].data)
        self.assertNotIn("comments", second_payload)
        self.assertEqual(second_payload["event"], "REQUEST_CHANGES")

    def test_submit_review_falls_back_to_comment_on_own_pr(self):
        client = GitHubClient("owner/repo", "tok")
        responses = [
            http_error(422, "Can not request changes on your own pull request"),
            http_error(422, "Can not request changes on your own pull request"),
            FakeResponse({"id": 10}),
        ]
        with patch("review_agent.github.urlopen", side_effect=responses) as open_mock:
            result = client.submit_review(3, "Body", "REQUEST_CHANGES", [])
        self.assertEqual(result.kind, "issue_comment")
        self.assertEqual(open_mock.call_count, 3)
        last_request = open_mock.call_args_list[-1].args[0]
        self.assertTrue(last_request.full_url.endswith("/issues/3/comments"))
        payload = json.loads(last_request.data)
        self.assertEqual(payload["body"], "Body")

    def test_submit_review_does_not_mask_server_errors(self):
        client = GitHubClient("owner/repo", "tok")
        with patch(
            "review_agent.github.urlopen",
            side_effect=[http_error(500, "boom")],
        ) as open_mock:
            with self.assertRaises(GitHubError) as context:
                client.submit_review(3, "Body", "COMMENT", [])
        self.assertEqual(context.exception.status, 500)
        self.assertEqual(open_mock.call_count, 1)

    def test_client_validates_repository_and_reports_network_errors(self):
        with self.assertRaises(GitHubError):
            GitHubClient("not-a-repo", "tok")
        with self.assertRaises(GitHubError):
            GitHubClient("owner/repo", "")
        client = GitHubClient("owner/repo", "tok")
        with patch("review_agent.github.urlopen", side_effect=URLError("offline")):
            with self.assertRaises(GitHubError):
                client.get_pull_request(1)


class RepoTests(unittest.TestCase):
    def setUp(self):
        self.repo = TempGitRepo()
        self.repo.write(
            "server.py",
            "line one\nalpha = 1\nline three\nline four\n",
        )
        self.repo.write("delete_me.py", "old = True\n")
        self.repo.write("docs/old.txt", "documentation\ncontent\n")
        self.repo.write("keep.txt", "literal a.b(c) [x]\n")
        self.base = self.repo.commit("base")

        self.repo.write(
            "server.py",
            "line one\nalpha = 2\nline three\nline four\nline five\n",
        )
        self.repo.write("new.py", "def helper():\n    return 'token_secret'\n")
        self.repo.git("mv", "docs/old.txt", "docs/new.txt")
        (self.repo.root / "delete_me.py").unlink()
        self.head = self.repo.commit("head")
        self.ctx = RepoContext(self.repo.root, self.base, self.head)

    def tearDown(self):
        self.repo.cleanup()

    def test_changed_files_and_line_map(self):
        changed = {(item.status, item.path, item.old_path) for item in self.ctx.changed_files()}
        self.assertIn(("M", "server.py", None), changed)
        self.assertIn(("A", "new.py", None), changed)
        self.assertIn(("D", "delete_me.py", None), changed)
        self.assertIn(("R", "docs/new.txt", "docs/old.txt"), changed)
        line_map = self.ctx.changed_new_lines()
        self.assertEqual(line_map["server.py"], {2, 5})
        self.assertEqual(line_map["new.py"], {1, 2})
        self.assertNotIn("delete_me.py", line_map)
        self.assertIn("server.py", self.ctx.changed_file_paths())
        self.assertIn("docs/old.txt", self.ctx.changed_file_paths())

    def test_get_diff_and_stat(self):
        diff = self.ctx.get_diff("server.py")
        self.assertIn("-alpha = 1", diff)
        self.assertIn("+alpha = 2", diff)
        self.assertIn("+line five", diff)
        self.assertNotIn("new.py", diff)
        self.assertIn("new.py", self.ctx.get_diff("new.py"))
        self.assertIn("no changes", self.ctx.get_diff("keep.txt"))
        truncated = self.ctx.get_diff(max_chars=500)
        self.assertIn("diff truncated", truncated)
        self.assertLessEqual(len(truncated), 600)
        self.assertIn("server.py", self.ctx.diff_stat())

    def test_read_file_and_read_base_file(self):
        content = self.ctx.read_file("server.py")
        self.assertIn("server.py (1-5 of 5 lines)", content)
        self.assertIn("   2: alpha = 2", content)
        ranged = self.ctx.read_file("server.py", start_line=3, end_line=4)
        self.assertIn("server.py (3-4 of 5 lines)", ranged)
        self.assertNotIn("alpha = 2", ranged)
        past_end = self.ctx.read_file("server.py", start_line=50)
        self.assertIn("past end of file", past_end)
        base_content = self.ctx.read_base_file("server.py")
        self.assertIn("alpha = 1", base_content)
        self.assertNotIn("line five", base_content)
        with self.assertRaises(RepoError):
            self.ctx.read_base_file("new.py")
        with self.assertRaises(RepoError):
            self.ctx.read_file("missing.py")

        clamped = self.ctx.read_file("server.py", start_line=-5, end_line=9999)
        self.assertIn("1-5 of 5 lines", clamped)

    def test_search_code_is_literal_and_bounded(self):
        self.assertEqual(
            self.ctx.search_code("alpha = 2"),
            "server.py:2:alpha = 2",
        )
        self.assertEqual(
            self.ctx.search_code("a.b(c) [x]"),
            "keep.txt:1:literal a.b(c) [x]",
        )
        self.assertEqual(self.ctx.search_code("token_secret"), "new.py:2:    return 'token_secret'")
        self.assertEqual(self.ctx.search_code("token_secret", path="new.py"), "new.py:2:    return 'token_secret'")
        self.assertEqual(self.ctx.search_code("not-present-anywhere"), "(no matches)")
        with self.assertRaises(RepoError):
            self.ctx.search_code("")

    def test_path_validation_rejects_escapes_and_metadata(self):
        self.assertEqual(normalize_repo_path("./a//b.py"), "a/b.py")
        self.assertEqual(normalize_repo_path("a\\b.py"), "a/b.py")
        for bad in ("", "../secret", "a/../../secret", "/etc/passwd", ".git/HEAD", "a/.git/config"):
            with self.subTest(bad=bad), self.assertRaises(RepoError):
                normalize_repo_path(bad)
        for bad in ("../outside.txt", "/etc/passwd", ".git/HEAD", "docs/../../x"):
            with self.subTest(bad=bad), self.assertRaises(RepoError):
                self.ctx.read_file(bad)
        with self.assertRaises(RepoError):
            self.ctx.search_code("x", path="../outside")

    def test_invalid_revisions_and_non_repository_raise(self):
        with self.assertRaises(RepoError):
            RepoContext(self.repo.root, "does-not-exist", self.head)
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(RepoError):
                RepoContext(directory, "HEAD", "HEAD")


class CliTests(unittest.TestCase):
    def test_missing_base_is_reported(self):
        stderr = io.StringIO()
        with patch.dict(os.environ, {}, clear=True), contextlib.redirect_stderr(stderr):
            from review_agent.__main__ import main

            code = main(["--dry-run"])
        self.assertEqual(code, 2)
        self.assertIn("--base or BASE_SHA is required", stderr.getvalue())

    def test_dry_run_without_credentials_fails_clearly(self):
        stderr = io.StringIO()
        with patch.dict(os.environ, {}, clear=True), contextlib.redirect_stderr(stderr):
            from review_agent.__main__ import main

            code = main(["--base", "HEAD", "--dry-run"])
        self.assertEqual(code, 2)
        self.assertIn("no API key configured", stderr.getvalue())

    def test_ci_without_credentials_skips_gracefully(self):
        stdout = io.StringIO()
        with tempfile.TemporaryDirectory() as tempdir:
            summary_path = Path(tempdir) / "summary.md"
            env = {"GITHUB_STEP_SUMMARY": str(summary_path)}
            with patch.dict(os.environ, env, clear=True), contextlib.redirect_stdout(stdout):
                from review_agent.__main__ import main

                code = main(
                    [
                        "--base",
                        "HEAD",
                        "--repo-root",
                        tempdir,
                        "--repo",
                        "owner/repo",
                        "--pr-number",
                        "1",
                    ]
                )
            summary = summary_path.read_text(encoding="utf-8")
        self.assertEqual(code, 0)
        self.assertIn("AI review skipped", stdout.getvalue())
        self.assertIn("AI review skipped", summary)


@unittest.skipUnless(HAS_LANGCHAIN, "LangChain review dependencies are not installed")
class AgentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            import review_agent.agent  # noqa: F401
        except Exception as error:
            raise unittest.SkipTest(f"LangChain agent unavailable: {error}")

    def setUp(self):
        self.repo = TempGitRepo()
        self.repo.write("server.py", "def add(a, b):\n    return a + b\n")
        self.base = self.repo.commit("base")
        self.repo.write("server.py", "def add(a, b):\n    return a - b\n")
        self.head = self.repo.commit("head")
        self.ctx = RepoContext(self.repo.root, self.base, self.head)

    def tearDown(self):
        self.repo.cleanup()

    def test_tools_read_repository_and_report_errors(self):
        from review_agent.agent import build_tools

        tools = {tool.name: tool for tool in build_tools(self.ctx)}
        self.assertEqual(
            set(tools),
            {"list_changed_files", "get_diff", "read_file", "read_base_file", "search_code"},
        )
        self.assertIn("M\tserver.py", tools["list_changed_files"].invoke({}))
        self.assertIn("+    return a - b", tools["get_diff"].invoke({"path": "server.py"}))
        self.assertIn("   2:     return a - b", tools["read_file"].invoke({"path": "server.py"}))
        self.assertIn("return a + b", tools["read_base_file"].invoke({"path": "server.py"}))
        self.assertIn("server.py:2:", tools["search_code"].invoke({"query": "return a - b"}))
        self.assertIn("Error:", tools["read_file"].invoke({"path": "../escape"}))

    def test_run_review_uses_tools_and_structured_output(self):
        from langchain_core.language_models.chat_models import BaseChatModel
        from langchain_core.messages import AIMessage
        from langchain_core.outputs import ChatGeneration, ChatResult
        from pydantic import Field

        from review_agent.agent import run_review

        class ScriptedChatModel(BaseChatModel):
            responses: list[AIMessage]
            index: int = 0
            bound_tools: list = Field(default_factory=list)

            @property
            def _llm_type(self):
                return "scripted"

            def bind_tools(self, tools, **kwargs):
                self.bound_tools.append([getattr(tool, "name", str(tool)) for tool in tools])
                return self

            def _generate(self, messages, stop=None, run_manager=None, **kwargs):
                message = self.responses[min(self.index, len(self.responses) - 1)]
                self.index += 1
                return ChatResult(generations=[ChatGeneration(message=message)])

        read_call = AIMessage(
            content="",
            tool_calls=[
                {"name": "read_file", "args": {"path": "server.py"}, "id": "call_read"}
            ],
        )
        final_call = AIMessage(
            content="",
            tool_calls=[
                {
                    "name": "AgentReview",
                    "args": {
                        "verdict": "REQUEST_CHANGES",
                        "summary": "add() now subtracts.",
                        "findings": [
                            {
                                "severity": "high",
                                "category": "regression",
                                "file": "server.py",
                                "line": 2,
                                "title": "add() subtracts",
                                "comment": "add(2, 3) returns -1 instead of 5.",
                                "suggestion": "return a + b",
                            }
                        ],
                        "suggested_tests": ["add(2, 3) == 5"],
                    },
                    "id": "call_review",
                }
            ],
        )
        model = ScriptedChatModel(responses=[read_call, final_call])
        review = run_review(
            self.ctx,
            {"title": "Break add", "body": "Refactor"},
            model=model,
        )
        self.assertEqual(review.verdict, "REQUEST_CHANGES")
        self.assertEqual(review.findings[0].file, "server.py")
        self.assertEqual(review.findings[0].line, 2)
        self.assertEqual(review.suggested_tests, ["add(2, 3) == 5"])
        self.assertIn("read_file", model.bound_tools[0])
        self.assertIn("AgentReview", model.bound_tools[0])

    def test_cli_posts_review_and_exits_for_blocking_verdict(self):
        from review_agent import __main__ as cli

        review = Review(
            verdict="COMMENT",
            summary="Looks good with a note.",
            findings=[
                Finding(
                    severity="low",
                    category="tests",
                    file="server.py",
                    line=2,
                    title="Add a test",
                    comment="Please test addition.",
                )
            ],
        )
        client = MagicMock()
        client.pull_request_metadata.return_value = {
            "title": "Change add",
            "body": "",
            "author": "author",
            "number": 5,
        }
        client.submit_review.return_value = PostResult(kind="review", response={"id": 1})

        env = {
            "GITHUB_TOKEN": "tok",
            "GITHUB_REPOSITORY": "owner/repo",
            "PR_NUMBER": "5",
            "AI_REVIEW_API_KEY": "test-key",
        }
        with patch.dict(os.environ, env, clear=True), patch(
            "review_agent.agent.run_review", return_value=review
        ), patch.object(cli, "GitHubClient", return_value=client):
            code = cli.main(
                ["--repo-root", str(self.repo.root), "--base", self.base, "--head", self.head]
            )
        self.assertEqual(code, 0)
        args, kwargs = client.submit_review.call_args
        self.assertEqual(args[0], 5)
        self.assertEqual(kwargs["event"], "COMMENT")
        self.assertEqual(len(kwargs["comments"]), 1)

        blocking_review = Review(
            verdict="REQUEST_CHANGES",
            summary="Broken add().",
            findings=[
                Finding(
                    severity="high",
                    category="regression",
                    file="server.py",
                    line=2,
                    title="Broken add",
                    comment="Subtracts instead of adds.",
                )
            ],
        )
        with patch.dict(os.environ, env, clear=True), patch(
            "review_agent.agent.run_review", return_value=blocking_review
        ), patch.object(cli, "GitHubClient", return_value=client):
            code = cli.main(
                ["--repo-root", str(self.repo.root), "--base", self.base, "--head", self.head]
            )
        self.assertEqual(code, 1)
        self.assertEqual(
            client.submit_review.call_args.kwargs["event"], "REQUEST_CHANGES"
        )


if __name__ == "__main__":
    unittest.main()
