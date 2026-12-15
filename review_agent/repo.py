"""Read-only git repository access used by the review agent (stdlib only)."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import re
import subprocess

MAX_DIFF_DEFAULT = 12_000
MAX_READ_LINES = 400
MAX_SEARCH_MATCHES = 80
MAX_SEARCH_LINE_CHARS = 240
MAX_SEARCH_CHARS = 12_000


class RepoError(RuntimeError):
    """Raised when repository data cannot be read safely."""


@dataclass(frozen=True)
class ChangedFile:
    status: str
    path: str
    old_path: str | None = None


def normalize_repo_path(path: str) -> str:
    """Return a safe repository-relative POSIX path or raise RepoError."""
    if not isinstance(path, str):
        raise RepoError("Path must be a string")
    cleaned = path.strip().replace("\\", "/")
    if not cleaned:
        raise RepoError("Path is empty")
    if cleaned.startswith("/") or re.match(r"^[A-Za-z]:/", cleaned):
        raise RepoError("Path must be relative to the repository root")
    parts = [part for part in cleaned.split("/") if part not in ("", ".")]
    if not parts:
        raise RepoError("Path is empty")
    if any(part == ".." for part in parts):
        raise RepoError("Path must not escape the repository")
    if any(part == ".git" for part in parts):
        raise RepoError("Refusing to access .git metadata")
    return "/".join(parts)


class RepoContext:
    """Immutable view of a pull request diff with bounded read helpers."""

    def __init__(self, repo_root: str | Path, base: str, head: str = "HEAD"):
        self.root = Path(repo_root).resolve()
        if not self.root.is_dir():
            raise RepoError(f"Repository root does not exist: {self.root}")
        if not base or not str(base).strip():
            raise RepoError("A base revision is required")
        if not head or not str(head).strip():
            raise RepoError("A head revision is required")
        self.base = self._rev_parse(str(base).strip())
        self.head = self._rev_parse(str(head).strip())
        self.merge_base = self._merge_base()
        self._changed_cache: list[ChangedFile] | None = None
        self._new_lines_cache: dict[str, set[int]] | None = None

    def _git(
        self,
        *args: str,
        ok_codes: tuple[int, ...] = (0,),
        timeout: int = 60,
    ) -> str:
        try:
            result = subprocess.run(
                ["git", "-C", str(self.root), *args],
                capture_output=True,
                text=True,
                errors="replace",
                timeout=timeout,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as error:
            raise RepoError(f"Unable to run git: {error}") from error
        if result.returncode not in ok_codes:
            detail = result.stderr.strip() or result.stdout.strip() or f"exit code {result.returncode}"
            raise RepoError(f"git {' '.join(args[:3])} failed: {detail[:400]}")
        return result.stdout

    def _rev_parse(self, rev: str) -> str:
        if rev.startswith("-"):
            raise RepoError("Revision must not start with '-'")
        return self._git("rev-parse", "--verify", f"{rev}^{{commit}}").strip()

    def _merge_base(self) -> str:
        return self._git("merge-base", self.base, self.head).strip()

    def display_revs(self) -> dict[str, str]:
        return {"base": self.base, "head": self.head, "merge_base": self.merge_base}

    def changed_files(self) -> list[ChangedFile]:
        if self._changed_cache is not None:
            return list(self._changed_cache)
        output = self._git(
            "diff",
            "--name-status",
            "--find-renames",
            "--no-color",
            self.merge_base,
            self.head,
        )
        files: list[ChangedFile] = []
        for line in output.splitlines():
            if not line.strip():
                continue
            parts = line.split("\t")
            status = parts[0][:1] or "M"
            if status in ("R", "C") and len(parts) >= 3:
                files.append(ChangedFile(status=status, path=parts[2], old_path=parts[1]))
            elif len(parts) >= 2:
                files.append(ChangedFile(status=status, path=parts[1], old_path=None))
        self._changed_cache = files
        return list(files)

    def changed_file_paths(self) -> set[str]:
        paths: set[str] = set()
        for changed in self.changed_files():
            paths.add(changed.path)
            if changed.old_path:
                paths.add(changed.old_path)
        return paths

    def changed_new_lines(self) -> dict[str, set[int]]:
        """Map added/modified files to new-side line numbers that were changed."""
        if self._new_lines_cache is not None:
            return {path: set(lines) for path, lines in self._new_lines_cache.items()}
        output = self._git(
            "diff",
            "--unified=0",
            "--find-renames",
            "--no-color",
            "--no-ext-diff",
            self.merge_base,
            self.head,
        )
        line_map: dict[str, set[int]] = {}
        current_path: str | None = None
        for line in output.splitlines():
            if line.startswith("diff --git "):
                current_path = None
            elif line.startswith("+++ "):
                target = line[4:].strip()
                if target == "/dev/null":
                    current_path = None
                elif target.startswith("b/"):
                    current_path = target[2:]
                else:
                    current_path = target
                if current_path:
                    line_map.setdefault(current_path, set())
            elif line.startswith("@@ ") and current_path:
                match = re.match(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@", line)
                if not match:
                    continue
                start = int(match.group(1))
                count = int(match.group(2) or "1")
                if count > 0:
                    line_map[current_path].update(range(start, start + count))
        self._new_lines_cache = line_map
        return {path: set(lines) for path, lines in line_map.items()}

    def diff_stat(self, max_chars: int = 4_000) -> str:
        output = self._git(
            "diff",
            "--stat",
            "--find-renames",
            "--no-color",
            self.merge_base,
            self.head,
        )
        return _clip(output.strip(), max_chars)

    def get_diff(self, path: str = "", max_chars: int = MAX_DIFF_DEFAULT) -> str:
        args = [
            "diff",
            "--no-color",
            "--find-renames",
            "--unified=3",
            "--no-ext-diff",
            self.merge_base,
            self.head,
        ]
        if path:
            args.extend(["--", normalize_repo_path(path)])
        try:
            max_chars = int(max_chars)
        except (TypeError, ValueError):
            max_chars = MAX_DIFF_DEFAULT
        max_chars = max(500, min(max_chars, 60_000))
        output = self._git(*args)
        if not output.strip():
            return "(no changes for the requested path)"
        if len(output) > max_chars:
            suffix = (
                f"\n... [diff truncated: {len(output)} chars total; "
                "use get_diff(path=...) for a single file or read_file(...)]"
            )
            return output[: max(0, max_chars - len(suffix))] + suffix
        return output

    def _show_file(self, rev: str, path: str) -> str:
        rel = normalize_repo_path(path)
        return self._git("show", f"{rev}:{rel}")

    def read_file(
        self,
        path: str,
        start_line: int = 1,
        end_line: int | None = 200,
    ) -> str:
        return self._read_revision(self.head, path, start_line, end_line)

    def read_base_file(
        self,
        path: str,
        start_line: int = 1,
        end_line: int | None = 200,
    ) -> str:
        return self._read_revision(self.merge_base, path, start_line, end_line)

    def _read_revision(
        self,
        rev: str,
        path: str,
        start_line: int,
        end_line: int | None,
    ) -> str:
        rel = normalize_repo_path(path)
        try:
            content = self._show_file(rev, rel)
        except RepoError as error:
            raise RepoError(f"Unable to read '{rel}': {error}") from error
        if "\x00" in content:
            return f"{rel}: binary file, cannot display"
        lines = content.splitlines()
        total = len(lines)
        if total == 0:
            return f"{rel}: file is empty"
        start = _to_int(start_line, 1)
        end = _to_int(end_line, start + 199)
        start = max(1, start)
        end = max(start, end)
        if end - start + 1 > MAX_READ_LINES:
            end = start + MAX_READ_LINES - 1
        if start > total:
            return f"{rel}: start line {start} is past end of file ({total} lines)"
        end = min(end, total)
        rendered = [f"{number:>4}: {lines[number - 1]}" for number in range(start, end + 1)]
        header = f"{rel} ({start}-{end} of {total} lines)"
        if end < total:
            header += f"; call read_file with start_line={end + 1} to continue"
        return header + "\n" + "\n".join(rendered)

    def search_code(self, query: str, path: str = "") -> str:
        if not isinstance(query, str) or not query.strip():
            raise RepoError("Search query is empty")
        query = query.strip()
        if len(query) > 300:
            raise RepoError("Search query is too long (max 300 chars)")
        args = ["grep", "-n", "-I", "-F", "--no-color", "-e", query, self.head]
        if path and path.strip() not in (".", "./"):
            args.extend(["--", normalize_repo_path(path)])
        output = self._git(*args, ok_codes=(0, 1))
        if not output.strip():
            return "(no matches)"
        prefix = f"{self.head}:"
        matches: list[str] = []
        total_chars = 0
        for raw in output.splitlines():
            line = raw[len(prefix):] if raw.startswith(prefix) else raw
            line = _clip(line, MAX_SEARCH_LINE_CHARS)
            if total_chars + len(line) + 1 > MAX_SEARCH_CHARS:
                matches.append("... [more matches truncated]")
                break
            matches.append(line)
            total_chars += len(line) + 1
            if len(matches) >= MAX_SEARCH_MATCHES:
                matches.append("... [more matches truncated]")
                break
        return "\n".join(matches)


def _clip(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 3)] + "..."


def _to_int(value: object, default: int) -> int:
    if isinstance(value, bool):
        return default
    try:
        return int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return default
