from __future__ import annotations

import os
import platform
import shutil
import signal
import subprocess
import threading
import time
import uuid
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path

MAX_MANAGED_PROCESSES = 50
EXITED_PROCESS_TTL_SECONDS = 600

from fastmcp import FastMCP

from .config import LimitsConfig
from .sandbox import WorkspaceSandbox, audit_logger, decode_bytes_safe, detect_delete_command, truncate_text


@dataclass
class ManagedProcess:
    process_id: str
    command: str
    cwd: str
    proc: subprocess.Popen[bytes]
    started_at: float = field(default_factory=time.time)
    output: deque[str] = field(default_factory=lambda: deque(maxlen=1000))
    lock: threading.Lock = field(default_factory=threading.Lock)

    def append_line(self, line: str) -> None:
        with self.lock:
            self.output.append(line)

    def get_output(self) -> str:
        with self.lock:
            return "".join(self.output)


class ProcessManager:
    """Lightweight cross-platform background process manager for debuggers, watchers, and servers."""

    def __init__(self) -> None:
        self._procs: dict[str, ManagedProcess] = {}
        self._lock = threading.Lock()

    def _reader(self, managed: ManagedProcess) -> None:
        assert managed.proc.stdout is not None
        try:
            for raw_line in iter(managed.proc.stdout.readline, b""):
                managed.append_line(decode_bytes_safe(raw_line))
        except Exception:
            pass

    def _prune_exited(self) -> None:
        """Remove old exited process entries so the process table does not grow unbounded."""
        now = time.time()
        with self._lock:
            to_delete = [
                pid
                for pid, m in self._procs.items()
                if m.proc.poll() is not None and (now - m.started_at) > EXITED_PROCESS_TTL_SECONDS
            ]
            for pid in to_delete:
                self._procs.pop(pid, None)
            if len(self._procs) >= MAX_MANAGED_PROCESSES:
                exited = [
                    (m.started_at, pid)
                    for pid, m in self._procs.items()
                    if m.proc.poll() is not None
                ]
                exited.sort()
                for _, pid in exited[: max(1, len(self._procs) - MAX_MANAGED_PROCESSES + 1)]:
                    self._procs.pop(pid, None)

    def start(self, command: str, cwd: Path) -> ManagedProcess:
        self._prune_exited()
        proc_id = uuid.uuid4().hex[:8]
        env = os.environ.copy()
        env.setdefault("PYTHONIOENCODING", "utf-8")
        popen_kwargs: dict[str, object] = {
            "shell": True,
            "cwd": str(cwd),
            "stdin": subprocess.PIPE,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.STDOUT,
            "env": env,
        }
        if os.name != "nt":
            popen_kwargs["start_new_session"] = True
        proc = subprocess.Popen(command, **popen_kwargs)  # type: ignore[arg-type]
        managed = ManagedProcess(process_id=proc_id, command=command, cwd=str(cwd), proc=proc)
        t = threading.Thread(target=self._reader, args=(managed,), daemon=True)
        t.start()
        with self._lock:
            self._procs[proc_id] = managed
        return managed

    def get(self, proc_id: str) -> ManagedProcess | None:
        with self._lock:
            return self._procs.get(proc_id)

    def list_all(self) -> list[ManagedProcess]:
        with self._lock:
            return list(self._procs.values())

    def kill(self, proc_id: str) -> bool:
        managed = self.get(proc_id)
        if not managed:
            return False
        if managed.proc.poll() is None:
            self._terminate_tree(managed.proc)
        return True

    def _terminate_tree(self, proc: subprocess.Popen[bytes]) -> None:
        """Terminate a process and all of its child processes cross-platform."""
        if proc.poll() is not None:
            return
        if os.name == "nt":
            try:
                subprocess.run(
                    ["taskkill", "/T", "/F", "/PID", str(proc.pid)],
                    capture_output=True,
                    timeout=5,
                    check=False,
                )
            except OSError:
                proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
        else:
            try:
                pgid = os.getpgid(proc.pid)
                os.killpg(pgid, signal.SIGTERM)
            except OSError:
                proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                except OSError:
                    proc.kill()

    def kill_all(self) -> None:
        for managed in self.list_all():
            if managed.proc.poll() is None:
                try:
                    self._terminate_tree(managed.proc)
                except OSError:
                    pass


def register_exec_tools(
    mcp: FastMCP,
    sandbox: WorkspaceSandbox,
    limits: LimitsConfig,
    process_manager: ProcessManager | None = None,
) -> ProcessManager:
    """Register cross-platform command execution, background debug process, and environment tools."""
    pm = process_manager or ProcessManager()

    _read_only = {
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False,
    }
    _exec_mutating = {
        "readOnlyHint": False,
        "destructiveHint": False,
        "idempotentHint": False,
        "openWorldHint": False,
    }

    @mcp.tool(annotations=_exec_mutating)
    def run_command(command: str, cwd: str = ".", timeout: int | None = None) -> str:
        """Run a shell command (build, test, lint, batch debugger, script) inside the workspace."""
        sandbox.require_exec()
        work_dir = sandbox.resolve_path(cwd)
        delete_reason = detect_delete_command(command)
        if delete_reason:
            if not sandbox.permissions.is_full_access_active:
                audit_logger.warning(
                    "[AUDIT][BLOCKED_DELETE_CMD] tool=run_command mode=%s reason='%s' command=%r",
                    sandbox.permissions.effective_mode,
                    delete_reason,
                    command,
                )
                raise PermissionError(
                    f"Blocked delete command ({delete_reason}) in '{sandbox.permissions.effective_mode}' mode. "
                    "Use `delete_file` to safely move files to the Recycle Bin / Trash, "
                    "or explicitly enable dangerous `full_access` mode to allow delete commands."
                )
            audit_logger.warning(
                "[AUDIT][DELETE_CMD] tool=run_command mode=full_access reason='%s' command=%r",
                delete_reason,
                command,
            )
        if not work_dir.exists() or not work_dir.is_dir():
            return f"Error: working directory does not exist: {cwd}"

        eff_timeout = limits.default_command_timeout if timeout is None else timeout
        eff_timeout = max(1, min(eff_timeout, limits.max_command_timeout))

        env = os.environ.copy()
        env.setdefault("PYTHONIOENCODING", "utf-8")

        start = time.monotonic()
        try:
            proc = subprocess.run(
                command,
                shell=True,
                cwd=str(work_dir),
                capture_output=True,
                timeout=eff_timeout,
                env=env,
                check=False,
            )
            elapsed = time.monotonic() - start
        except subprocess.TimeoutExpired as exc:
            out_bytes = exc.stdout or b""
            err_bytes = exc.stderr or b""
            partial = decode_bytes_safe(out_bytes)
            partial_err = decode_bytes_safe(err_bytes)
            msg = f"Error: command timed out after {eff_timeout}s."
            if partial.strip():
                msg += f"\n[stdout]\n{partial}"
            if partial_err.strip():
                msg += f"\n[stderr]\n{partial_err}"
            return truncate_text(msg, limits.max_output_chars)
        except OSError as exc:
            return f"Error executing command: {exc}"

        stdout = decode_bytes_safe(proc.stdout)
        stderr = decode_bytes_safe(proc.stderr)
        parts = [f"exit={proc.returncode} elapsed={elapsed:.2f}s cwd={sandbox.display_path(work_dir)}"]
        if stdout.strip():
            parts.append(f"[stdout]\n{stdout.rstrip()}")
        if stderr.strip():
            parts.append(f"[stderr]\n{stderr.rstrip()}")
        if len(parts) == 1:
            parts.append("(no output)")
        return truncate_text("\n".join(parts), limits.max_output_chars)

    @mcp.tool(annotations=_exec_mutating)
    def start_process(command: str, cwd: str = ".") -> str:
        """Start a background/interactive process (e.g., gdb/lldb/cdb, dev server, watcher)."""
        sandbox.require_process()
        work_dir = sandbox.resolve_path(cwd)
        delete_reason = detect_delete_command(command)
        if delete_reason:
            if not sandbox.permissions.is_full_access_active:
                audit_logger.warning(
                    "[AUDIT][BLOCKED_DELETE_CMD] tool=start_process mode=%s reason='%s' command=%r",
                    sandbox.permissions.effective_mode,
                    delete_reason,
                    command,
                )
                raise PermissionError(
                    f"Blocked delete command ({delete_reason}) in '{sandbox.permissions.effective_mode}' mode."
                )
            audit_logger.warning(
                "[AUDIT][DELETE_CMD] tool=start_process mode=full_access reason='%s' command=%r",
                delete_reason,
                command,
            )
        if not work_dir.exists() or not work_dir.is_dir():
            return f"Error: working directory does not exist: {cwd}"
        managed = pm.start(command, work_dir)
        return (
            f"Started process_id={managed.process_id} pid={managed.proc.pid} "
            f"cwd={sandbox.display_path(work_dir)} command={command}"
        )

    @mcp.tool(annotations=_exec_mutating)
    def manage_process(action: str, process_id: str | None = None, input_text: str | None = None) -> str:
        """Manage background processes: action='list' | 'status' | 'send_input' | 'kill'."""
        act = action.lower().strip()
        if act == "list":
            items = pm.list_all()
            if not items:
                return "No managed processes."
            lines = []
            for m in items:
                rc = m.proc.poll()
                state = "running" if rc is None else f"exited({rc})"
                lines.append(f"{m.process_id} | pid={m.proc.pid} | {state} | {m.command}")
            return "\n".join(lines)

        if not process_id:
            return f"Error: process_id is required for action='{act}'."

        managed = pm.get(process_id)
        if not managed:
            return f"Error: unknown process_id '{process_id}'."

        if act == "status":
            rc = managed.proc.poll()
            state = "running" if rc is None else f"exited({rc})"
            out = managed.get_output()
            body = f"process_id={managed.process_id} state={state} pid={managed.proc.pid}\n{out or '(no output yet)'}"
            return truncate_text(body, limits.max_output_chars)

        if act == "send_input":
            sandbox.require_process()
            if managed.proc.poll() is not None:
                return f"Error: process '{process_id}' has already exited ({managed.proc.returncode})."
            if managed.proc.stdin is None:
                return f"Error: process '{process_id}' has no stdin pipe."
            data = (input_text or "")
            if not data.endswith("\n"):
                data += "\n"
            try:
                managed.proc.stdin.write(data.encode("utf-8"))
                managed.proc.stdin.flush()
            except OSError as exc:
                return f"Error sending input: {exc}"
            time.sleep(0.15)
            return truncate_text(
                f"Sent input to {process_id}.\n{managed.get_output() or '(no output yet)'}",
                limits.max_output_chars,
            )

        if act == "kill":
            sandbox.require_process()
            pm.kill(process_id)
            return f"Terminated process_id={process_id}."

        return f"Error: unknown action '{action}'. Use 'list', 'status', 'send_input', or 'kill'."

    @mcp.tool(annotations=_read_only)
    def workspace_info() -> str:
        """Inspect host OS, active/allowed workspaces, permission mode, and available dev/debug tools."""
        sandbox.maybe_reload()
        tools = ["git", "rg", "python", "python3", "node", "npm", "uv", "cargo", "go", "gcc", "clang", "gdb", "lldb", "cdb", "cmake"]
        available = [t for t in tools if shutil.which(t) is not None]
        p = sandbox.permissions
        ws_lines = []
        for idx, w in enumerate(sandbox.workspaces, start=1):
            marker = " [ACTIVE]" if w == sandbox.active_workspace else ""
            ws_lines.append(f"  {idx}. {w}{marker}")
        ws_list = "\n".join(ws_lines)
        mode_label = p.effective_mode
        if p.is_full_access_active:
            mode_label += " [DANGEROUS: workspace sandbox DISABLED]"
        elif p.mode == "full_access" and not p.allow_dangerous_full_access:
            mode_label += " (requested full_access ignored: allow_dangerous_full_access is false)"
        return (
            f"OS: {platform.system()} {platform.release()} ({platform.machine()})\n"
            f"Python: {platform.python_version()}\n"
            f"Permission Mode: {mode_label}\n"
            f"Capabilities: write={p.can_write()} delete={p.can_delete()} exec={p.can_exec()} process={p.can_manage_process()}\n"
            f"Active Workspace: {sandbox.active_workspace}\n"
            f"Allowed Workspaces:\n{ws_list}\n"
            f"Detected tools: {', '.join(available) or '(none)'}"
        )

    return pm
