from __future__ import annotations

import difflib
import fnmatch
import os
import re
import shutil
import subprocess
from pathlib import Path

from fastmcp import FastMCP

from .config import LimitsConfig
from .sandbox import WorkspaceSandbox, audit_logger, decode_bytes_safe, move_to_trash, truncate_text


def _run_git(args: list[str], cwd: Path, timeout: int, max_chars: int) -> str:
    if shutil.which("git") is None:
        return "Error: git is not installed or not on PATH."
    try:
        proc = subprocess.run(
            ["git", *args],
            cwd=str(cwd),
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return f"Error: git {' '.join(args)} timed out after {timeout}s."
    except OSError as exc:
        return f"Error running git: {exc}"

    stdout = decode_bytes_safe(proc.stdout)
    stderr = decode_bytes_safe(proc.stderr)
    output = stdout
    if stderr.strip():
        output = f"{stdout}\n[stderr]\n{stderr}" if stdout.strip() else stderr
    if proc.returncode != 0:
        return truncate_text(f"exit={proc.returncode}\n{output.strip()}", max_chars)
    return truncate_text(output.strip() or "(no output)", max_chars)


def register_fs_tools(mcp: FastMCP, sandbox: WorkspaceSandbox, limits: LimitsConfig) -> None:
    """Register Antigravity-style code reading, editing, searching, and review tools."""

    _read_only = {
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False,
    }
    _write_idempotent = {
        "readOnlyHint": False,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False,
    }
    _write_mutating = {
        "readOnlyHint": False,
        "destructiveHint": False,
        "idempotentHint": False,
        "openWorldHint": False,
    }

    @mcp.tool(annotations=_read_only)
    def list_dir(path: str = ".", depth: int = 2, include_hidden: bool = False) -> str:
        """List files and directories inside the allowed workspace as a tree."""
        target = sandbox.resolve_path(path)
        if not target.exists():
            return f"Error: path does not exist: {path}"
        if not target.is_dir():
            return f"Error: path is not a directory: {path}"

        depth = max(1, min(depth, 6))
        lines: list[str] = [f"{sandbox.display_path(target)}/"]
        max_entries = 300
        count = 0

        def walk(current: Path, level: int, prefix: str) -> None:
            nonlocal count
            if level > depth or count >= max_entries:
                return
            try:
                entries = sorted(
                    current.iterdir(),
                    key=lambda p: (not p.is_dir(), p.name.lower()),
                )
            except PermissionError:
                lines.append(f"{prefix}[permission denied]")
                return

            filtered: list[Path] = []
            for entry in entries:
                if not include_hidden and entry.name.startswith("."):
                    continue
                if entry.is_dir() and entry.name in sandbox.ignore_dirs:
                    continue
                filtered.append(entry)

            for idx, entry in enumerate(filtered):
                if count >= max_entries:
                    lines.append(f"{prefix}... [truncated after {max_entries} entries]")
                    return
                count += 1
                is_last = idx == len(filtered) - 1
                connector = "└── " if is_last else "├── "
                suffix = "/" if entry.is_dir() else ""
                lines.append(f"{prefix}{connector}{entry.name}{suffix}")
                if entry.is_dir() and level < depth:
                    extension = "    " if is_last else "│   "
                    walk(entry, level + 1, prefix + extension)

        walk(target, 1, "")
        return truncate_text("\n".join(lines), limits.max_output_chars)

    @mcp.tool(annotations=_read_only)
    def read_file(path: str, start_line: int = 1, end_line: int | None = None) -> str:
        """Read a text file with line numbers. Supports line ranges to conserve context."""
        target = sandbox.resolve_path(path)
        if not target.exists():
            return f"Error: file does not exist: {path}"
        if target.is_dir():
            return f"Error: '{path}' is a directory. Use list_dir instead."

        max_file_bytes = 5 * 1024 * 1024  # 5 MB safety cap
        file_size = target.stat().st_size
        with target.open("rb") as fh:
            head = fh.read(4096)
        if b"\x00" in head:
            return f"Error: '{path}' appears to be a binary file ({file_size} bytes)."
        if file_size > max_file_bytes:
            return (
                f"Error: '{path}' is too large to read directly ({file_size:,} bytes > {max_file_bytes:,} bytes limit). "
                "Use search_text or run_command to inspect specific parts."
            )

        data = target.read_bytes()

        text = decode_bytes_safe(data)
        all_lines = text.splitlines()
        total = len(all_lines)
        if total == 0:
            return f"[{sandbox.display_path(target)}] (empty file)"

        s = max(1, start_line)
        if end_line is None:
            e = min(total, s + limits.max_read_lines - 1)
        else:
            e = min(total, max(s, end_line))
            if (e - s + 1) > limits.max_read_lines:
                e = s + limits.max_read_lines - 1

        if s > total:
            return f"Error: start_line {s} exceeds total lines ({total}) in {sandbox.display_path(target)}."

        width = len(str(e))
        formatted = [f"{i:>{width}}| {all_lines[i - 1]}" for i in range(s, e + 1)]
        header = f"[{sandbox.display_path(target)}] lines {s}-{e} of {total}"
        if e < total:
            header += f" (more lines available; pass start_line={e + 1})"
        return truncate_text(header + "\n" + "\n".join(formatted), limits.max_output_chars)

    @mcp.tool(annotations=_write_idempotent)
    def write_file(path: str, content: str, create_dirs: bool = True) -> str:
        """Create a new file or overwrite an existing file inside the workspace."""
        sandbox.require_write()
        target = sandbox.resolve_path(path)
        if target.exists() and target.is_dir():
            return f"Error: '{path}' is a directory."
        if create_dirs:
            target.parent.mkdir(parents=True, exist_ok=True)
        elif not target.parent.exists():
            return f"Error: parent directory does not exist: {target.parent}"

        existed = target.exists()
        old_text_prev = decode_bytes_safe(target.read_bytes()) if existed else ""
        target.write_text(content, encoding="utf-8", newline="\n")
        line_count = len(content.splitlines())
        byte_count = len(content.encode("utf-8"))
        action = "Updated" if existed else "Created"
        rel = sandbox.display_path(target)
        if existed:
            old_lines = len(old_text_prev.splitlines())
            old_chars = len(old_text_prev)
            new_chars = len(content)
            if line_count < old_lines or new_chars < old_chars:
                audit_logger.warning(
                    "[AUDIT][CONTENT_REDUCED] tool=write_file file=%s lines=%d->%d (%+d) chars=%d->%d (%+d)",
                    rel,
                    old_lines,
                    line_count,
                    line_count - old_lines,
                    old_chars,
                    new_chars,
                    new_chars - old_chars,
                )
        return f"{action} {rel} ({line_count} lines, {byte_count} bytes)."

    @mcp.tool(annotations=_write_mutating)
    def edit_file(path: str, old_text: str, new_text: str, replace_all: bool = False) -> str:
        """Replace exact text in a file and return a unified diff preview for review."""
        sandbox.require_write()
        target = sandbox.resolve_path(path)
        if not target.exists():
            return f"Error: file does not exist: {path}"
        if target.is_dir():
            return f"Error: '{path}' is a directory."
        if not old_text:
            return "Error: old_text must not be empty."

        original = decode_bytes_safe(target.read_bytes())
        # Normalize CRLF only for matching if needed, while preserving original style when simple
        if old_text in original:
            content_for_edit = original
            search_text_val = old_text
            replace_text_val = new_text
        elif "\r\n" in original and old_text.replace("\n", "\r\n") in original:
            content_for_edit = original
            search_text_val = old_text.replace("\n", "\r\n")
            replace_text_val = new_text.replace("\n", "\r\n")
        else:
            return (
                f"Error: old_text not found in {sandbox.display_path(target)}. "
                "Read the file first and ensure exact indentation and whitespace."
            )

        occurrences = content_for_edit.count(search_text_val)
        if occurrences > 1 and not replace_all:
            return (
                f"Error: old_text matched {occurrences} times in {sandbox.display_path(target)}. "
                "Include more surrounding lines to make it unique, or set replace_all=True."
            )

        if replace_all:
            updated = content_for_edit.replace(search_text_val, replace_text_val)
            replaced = occurrences
        else:
            updated = content_for_edit.replace(search_text_val, replace_text_val, 1)
            replaced = 1

        target.write_bytes(updated.encode("utf-8"))

        old_lines = len(original.splitlines())
        new_lines = len(updated.splitlines())
        old_chars = len(original)
        new_chars = len(updated)
        rel = sandbox.display_path(target)
        if new_lines < old_lines or new_chars < old_chars or not replace_text_val:
            audit_logger.warning(
                "[AUDIT][CONTENT_REDUCED] tool=edit_file file=%s lines=%d->%d (%+d) chars=%d->%d (%+d) replacements=%d",
                rel,
                old_lines,
                new_lines,
                new_lines - old_lines,
                old_chars,
                new_chars,
                new_chars - old_chars,
                replaced,
            )

        diff = difflib.unified_diff(
            original.splitlines(keepends=False),
            updated.splitlines(keepends=False),
            fromfile=f"a/{rel}",
            tofile=f"b/{rel}",
            lineterm="",
            n=3,
        )
        diff_text = "\n".join(diff)
        return truncate_text(
            f"Edited {rel} ({replaced} replacement(s)).\n{diff_text}",
            limits.max_output_chars,
        )

    @mcp.tool(annotations=_write_mutating)
    def delete_file(path: str) -> str:
        """Delete a file by moving it to the OS Recycle Bin / Trash."""
        sandbox.require_delete()
        target = sandbox.resolve_path(path)
        if not target.exists():
            return f"Error: file does not exist: {path}"
        if target.is_dir():
            return f"Error: '{path}' is a directory; refusing recursive delete via delete_file."
        rel = sandbox.display_path(target)
        trash_location = move_to_trash(target)
        audit_logger.warning(
            "[AUDIT][DELETE] tool=delete_file action=MOVED_TO_TRASH mode=%s file=%s trash=%s",
            sandbox.permissions.effective_mode,
            rel,
            trash_location,
        )
        return f"Moved {rel} to Recycle Bin / Trash ({trash_location})."

    @mcp.tool(annotations=_read_only)
    def find_files(pattern: str = "*", path: str = ".", max_results: int = 100) -> str:
        """Find files matching a glob pattern (e.g. '*.py', '*main*') within the workspace."""
        target = sandbox.resolve_path(path)
        if not target.exists() or not target.is_dir():
            return f"Error: directory does not exist: {path}"

        limit = min(max(1, max_results), limits.max_search_results)
        matches: list[str] = []

        for root, dirs, files in os.walk(target):
            dirs[:] = [d for d in sorted(dirs) if d not in sandbox.ignore_dirs]
            for name in sorted(files):
                full = Path(root) / name
                rel = sandbox.display_path(full)
                if fnmatch.fnmatch(name, pattern) or fnmatch.fnmatch(rel, pattern):
                    matches.append(rel)
                    if len(matches) >= limit:
                        return truncate_text(
                            "\n".join(matches) + f"\n... [stopped at {limit} results]",
                            limits.max_output_chars,
                        )

        if not matches:
            return f"No files matched '{pattern}' under {sandbox.display_path(target)}."
        return truncate_text("\n".join(matches), limits.max_output_chars)

    @mcp.tool(annotations=_read_only)
    def search_text(
        pattern: str,
        path: str = ".",
        is_regex: bool = False,
        case_sensitive: bool = True,
        file_glob: str = "*",
    ) -> str:
        """Search text or regex across files in the workspace. Uses ripgrep if available."""
        target = sandbox.resolve_path(path)
        if not target.exists():
            return f"Error: path does not exist: {path}"

        max_results = limits.max_search_results
        rg_path = shutil.which("rg")
        if rg_path:
            cmd = [rg_path, "--line-number", "--no-heading", "--color", "never", "-m", "20"]
            if not is_regex:
                cmd.append("--fixed-strings")
            if not case_sensitive:
                cmd.append("--ignore-case")
            if file_glob and file_glob != "*":
                cmd.extend(["--glob", file_glob])
            for ig in sorted(sandbox.ignore_dirs):
                cmd.extend(["--glob", f"!{ig}/**"])
            cmd.extend(["--", pattern, str(target)])
            try:
                proc = subprocess.run(cmd, capture_output=True, timeout=20, check=False)
                out = decode_bytes_safe(proc.stdout)
                if proc.returncode == 1 or not out.strip():
                    return f"No matches for '{pattern}' in {sandbox.display_path(target)}."
                if proc.returncode not in (0, 1):
                    return f"Search error: {decode_bytes_safe(proc.stderr).strip()}"
                lines = out.splitlines()[:max_results]
                return truncate_text("\n".join(lines), limits.max_output_chars)
            except (subprocess.TimeoutExpired, OSError):
                pass  # Fallback to pure Python search

        # Pure Python cross-platform fallback
        flags = 0 if case_sensitive else re.IGNORECASE
        try:
            regex = re.compile(pattern if is_regex else re.escape(pattern), flags)
        except re.error as exc:
            return f"Error: invalid regex '{pattern}': {exc}"

        files_to_scan: list[Path]
        if target.is_file():
            files_to_scan = [target]
        else:
            files_to_scan = []
            for root, dirs, files in os.walk(target):
                dirs[:] = [d for d in sorted(dirs) if d not in sandbox.ignore_dirs]
                for fname in sorted(files):
                    if file_glob and file_glob != "*" and not fnmatch.fnmatch(fname, file_glob):
                        continue
                    files_to_scan.append(Path(root) / fname)

        results: list[str] = []
        for fpath in files_to_scan:
            if len(results) >= max_results:
                break
            try:
                if fpath.stat().st_size > 2 * 1024 * 1024:
                    continue
                raw = fpath.read_bytes()
                if b"\x00" in raw[:2048]:
                    continue
                text = decode_bytes_safe(raw)
            except OSError:
                continue
            rel = sandbox.display_path(fpath)
            for idx, line in enumerate(text.splitlines(), start=1):
                if regex.search(line):
                    results.append(f"{rel}:{idx}: {line[:300]}")
                    if len(results) >= max_results:
                        break

        if not results:
            return f"No matches for '{pattern}' in {sandbox.display_path(target)}."
        return truncate_text("\n".join(results), limits.max_output_chars)

    @mcp.tool(annotations=_read_only)
    def git_status(path: str = ".") -> str:
        """Show git working tree status for code review."""
        target = sandbox.resolve_path(path)
        return _run_git(["status", "--short", "--branch"], target, limits.default_command_timeout, limits.max_output_chars)

    @mcp.tool(annotations=_read_only)
    def git_diff(path: str = ".", staged: bool = False, file_path: str | None = None) -> str:
        """Show git diff (unstaged by default, or staged=True) for code review."""
        target = sandbox.resolve_path(path)
        args = ["diff"]
        if staged:
            args.append("--cached")
        if file_path:
            fp = Path(file_path).expanduser()
            candidate = fp if fp.is_absolute() else (target / fp)
            resolved_file = sandbox.resolve_path(candidate)
            args.extend(["--", str(resolved_file)])
        return _run_git(args, target, limits.default_command_timeout, limits.max_output_chars)

    @mcp.tool(annotations=_read_only)
    def git_log(path: str = ".", max_count: int = 10) -> str:
        """Show recent git commit history."""
        target = sandbox.resolve_path(path)
        count = max(1, min(max_count, 50))
        return _run_git(
            ["log", f"-n{count}", "--oneline", "--decorate"],
            target,
            limits.default_command_timeout,
            limits.max_output_chars,
        )
