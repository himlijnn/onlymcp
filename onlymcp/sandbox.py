from __future__ import annotations

import logging
import os
import platform
import re
import shutil
import time
from pathlib import Path
from typing import Iterable
from urllib.parse import quote

from .config import PermissionsConfig, load_config

logger = logging.getLogger("onlymcp.sandbox")
audit_logger = logging.getLogger("onlymcp.audit")

# Guardrail patterns matching common destructive file-deletion commands across CMD, PowerShell,
# POSIX shells, and inline scripts. Note: this is a safety guardrail against accidental deletion,
# not a hard security boundary (anyone allowed to run_command can craft obfuscated commands).
_DELETE_CMD_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "shell delete command",
        re.compile(
            r"(?:^|[;&|\r\n(]\s*)(?:rm|del|erase|rd|rmdir|unlink|shred|remove-item|ri)\b",
            re.IGNORECASE,
        ),
    ),
    ("git rm", re.compile(r"\bgit\s+rm\b", re.IGNORECASE)),
    ("git clean", re.compile(r"\bgit\s+clean\b[^\n;&|]*-[^\s]*f", re.IGNORECASE)),
    ("find -delete", re.compile(r"\bfind\b[^\n;&|]*\s-delete\b", re.IGNORECASE)),
    (
        "inline delete API",
        re.compile(
            r"(?:\bos\.(?:remove|unlink|rmdir)\s*\(|\bshutil\.rmtree\s*\(|\bPath\s*\([^)]*\)\.unlink\s*\(|"
            r"\bfs\.(?:unlink|rm|rmdir)(?:Sync)?\s*\(|"
            r"\[(?:System\.)?IO\.File\]::Delete\s*\(|\[(?:System\.)?IO\.Directory\]::Delete\s*\()",
            re.IGNORECASE,
        ),
    ),
)


def detect_delete_command(command: str) -> str | None:
    """Return a reason string if a shell command attempts to delete files/directories, else None."""
    for label, pattern in _DELETE_CMD_PATTERNS:
        if pattern.search(command):
            return label
    return None


def _unique_trash_dest(trash_dir: Path, name: str) -> Path:
    dest = trash_dir / name
    if not dest.exists():
        return dest
    stem = Path(name).stem
    suffix = Path(name).suffix
    stamp = int(time.time())
    idx = 1
    while True:
        candidate = trash_dir / f"{stem}_{stamp}_{idx}{suffix}"
        if not candidate.exists():
            return candidate
        idx += 1


def move_to_trash(target: Path) -> str:
    """Move a file (cross-platform) to the OS Recycle Bin / Trash without permanently deleting it."""
    resolved = target.resolve()
    system = platform.system()

    if system == "Windows":
        import ctypes
        from ctypes import wintypes

        class SHFILEOPSTRUCTW(ctypes.Structure):
            _fields_ = [
                ("hwnd", wintypes.HWND),
                ("wFunc", wintypes.UINT),
                ("pFrom", wintypes.LPCWSTR),
                ("pTo", wintypes.LPCWSTR),
                ("fFlags", ctypes.c_ushort),
                ("fAnyOperationsAborted", wintypes.BOOL),
                ("hNameMappings", wintypes.LPVOID),
                ("lpszProgressTitle", wintypes.LPCWSTR),
            ]

        FO_DELETE = 0x0003
        FOF_SILENT = 0x0004
        FOF_NOCONFIRMATION = 0x0010
        FOF_ALLOWUNDO = 0x0040
        FOF_NOERRORUI = 0x0400

        op = SHFILEOPSTRUCTW()
        op.wFunc = FO_DELETE
        op.pFrom = str(resolved) + "\0\0"
        op.pTo = None
        op.fFlags = FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI

        result = ctypes.windll.shell32.SHFileOperationW(ctypes.byref(op))
        if result != 0 or op.fAnyOperationsAborted:
            raise OSError(f"Windows Recycle Bin operation failed (code={result}, aborted={op.fAnyOperationsAborted}).")
        return "Windows Recycle Bin"

    if system == "Darwin":
        trash_dir = Path.home() / ".Trash"
        trash_dir.mkdir(parents=True, exist_ok=True)
        dest = _unique_trash_dest(trash_dir, resolved.name)
        shutil.move(str(resolved), str(dest))
        return str(dest)

    # Linux / BSD (FreeDesktop Trash spec)
    xdg_data = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share"))
    trash_files = xdg_data / "Trash" / "files"
    trash_info = xdg_data / "Trash" / "info"
    trash_files.mkdir(parents=True, exist_ok=True)
    trash_info.mkdir(parents=True, exist_ok=True)
    dest = _unique_trash_dest(trash_files, resolved.name)
    info_path = trash_info / f"{dest.name}.trashinfo"
    deletion_date = time.strftime("%Y-%m-%dT%H:%M:%S")
    info_path.write_text(
        f"[Trash Info]\nPath={quote(str(resolved))}\nDeletionDate={deletion_date}\n",
        encoding="utf-8",
    )
    shutil.move(str(resolved), str(dest))
    return str(dest)


class WorkspaceSandbox:
    """Enforces workspace boundaries and permissions, with optional live reload from config.yaml."""

    def __init__(
        self,
        workspaces: list[Path],
        ignore_dirs: Iterable[str] = (),
        *,
        active_workspace: Path | None = None,
        permissions: PermissionsConfig | None = None,
        config_path: Path | None = None,
    ) -> None:
        if not workspaces:
            raise ValueError("At least one workspace directory must be configured.")
        self.workspaces: list[Path] = [w.resolve() for w in workspaces]
        self.active_workspace: Path = (
            active_workspace.resolve()
            if active_workspace and active_workspace.resolve() in self.workspaces
            else self.workspaces[0]
        )
        self.permissions: PermissionsConfig = permissions or PermissionsConfig()
        self.ignore_dirs: set[str] = set(ignore_dirs)
        self.config_path: Path | None = config_path.resolve() if config_path else None
        self._config_mtime_ns: int | None = None
        if self.config_path and self.config_path.exists():
            self._config_mtime_ns = self.config_path.stat().st_mtime_ns

    def maybe_reload(self) -> None:
        """Hot-reload workspaces, active_workspace, and permissions when config.yaml changes on disk."""
        if not self.config_path or not self.config_path.exists():
            return
        try:
            mtime = self.config_path.stat().st_mtime_ns
        except OSError:
            return
        if self._config_mtime_ns == mtime:
            return
        try:
            cfg = load_config(self.config_path)
            self.workspaces = [w.resolve() for w in cfg.workspaces]
            self.active_workspace = (
                cfg.active_workspace.resolve()
                if cfg.active_workspace and cfg.active_workspace.resolve() in self.workspaces
                else self.workspaces[0]
            )
            self.permissions = cfg.permissions
            self.ignore_dirs = set(cfg.ignore_dirs)
            self._config_mtime_ns = mtime
            logger.info(
                "Reloaded config.yaml: active_workspace=%s mode=%s%s",
                self.active_workspace,
                self.permissions.effective_mode,
                " [DANGEROUS FULL ACCESS]" if self.permissions.is_full_access_active else "",
            )
        except Exception as exc:
            logger.warning("Failed to hot-reload config.yaml: %s", exc)

    @property
    def primary_root(self) -> Path:
        self.maybe_reload()
        return self.active_workspace

    def resolve_path(self, path: str | Path = ".") -> Path:
        """Resolve a user/LLM path against the active workspace and enforce allowed roots (unless full_access is explicitly enabled)."""
        self.maybe_reload()
        raw = Path(path).expanduser()
        if not raw.is_absolute():
            candidate = (self.active_workspace / raw).resolve()
        else:
            candidate = raw.resolve()

        if self.permissions.is_full_access_active:
            return candidate

        if not self.is_allowed(candidate):
            allowed = ", ".join(str(w) for w in self.workspaces)
            raise PermissionError(
                f"Access denied: '{path}' resolves to '{candidate}', which is outside allowed workspaces: [{allowed}]. "
                "Add the workspace via `onlymcp ws add <path>` or switch with `onlymcp ws use <name>`."
            )
        return candidate

    def is_allowed(self, resolved_path: Path) -> bool:
        for root in self.workspaces:
            try:
                resolved_path.relative_to(root)
                return True
            except ValueError:
                continue
        return False

    def require_write(self) -> None:
        self.maybe_reload()
        if not self.permissions.can_write():
            raise PermissionError(
                f"Permission denied: write/edit is disabled (mode='{self.permissions.effective_mode}', "
                f"allow_write={self.permissions.allow_write})."
            )

    def require_delete(self) -> None:
        self.maybe_reload()
        if not self.permissions.can_delete():
            raise PermissionError(
                f"Permission denied: delete is disabled (mode='{self.permissions.effective_mode}', "
                f"allow_delete={self.permissions.allow_delete})."
            )

    def require_exec(self) -> None:
        self.maybe_reload()
        if not self.permissions.can_exec():
            raise PermissionError(
                f"Permission denied: command execution is disabled (mode='{self.permissions.effective_mode}', "
                f"allow_exec={self.permissions.allow_exec})."
            )

    def require_process(self) -> None:
        self.maybe_reload()
        if not self.permissions.can_manage_process():
            raise PermissionError(
                f"Permission denied: background process management is disabled (mode='{self.permissions.effective_mode}', "
                f"allow_process={self.permissions.allow_process})."
            )

    def display_path(self, resolved_path: Path) -> str:
        """Return a readable POSIX-style path relative to the matching workspace if possible."""
        for root in self.workspaces:
            try:
                rel = resolved_path.relative_to(root)
                if len(self.workspaces) == 1:
                    return rel.as_posix() or "."
                return f"{root.name}/{rel.as_posix()}" if rel.as_posix() != "." else root.name
            except ValueError:
                continue
        return resolved_path.as_posix()

    def is_ignored(self, path: Path) -> bool:
        return any(part in self.ignore_dirs for part in path.parts)


def truncate_text(text: str, max_chars: int) -> str:
    """Truncate long output while preserving both head and tail for debugging context."""
    if max_chars <= 0 or len(text) <= max_chars:
        return text
    head_len = int(max_chars * 0.65)
    tail_len = max_chars - head_len
    omitted = len(text) - max_chars
    return (
        f"{text[:head_len]}\n"
        f"\n... [truncated {omitted} chars] ...\n\n"
        f"{text[-tail_len:]}"
    )


def decode_bytes_safe(data: bytes) -> str:
    """Decode process/file bytes cross-platform (UTF-8 first, then Windows GBK/locale fallback)."""
    for enc in ("utf-8", "utf-8-sig", "gb18030", "latin-1"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", errors="replace")
