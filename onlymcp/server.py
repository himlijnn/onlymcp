from __future__ import annotations

import argparse
import logging
import shlex
import sys
import threading
from pathlib import Path
from typing import Any

import uvicorn
from fastmcp import FastMCP

from .auth import GatewaySecurityMiddleware
from .config import (
    VALID_PERMISSION_MODES,
    AppConfig,
    ensure_default_config,
    is_placeholder_token,
    load_config,
    update_config_file,
)
from .oauth import OAuthServer
from .proxy import mount_backends
from .sandbox import WorkspaceSandbox
from .tools_exec import ProcessManager, register_exec_tools
from .tools_fs import register_fs_tools

logger = logging.getLogger("onlymcp")

_LEVEL_LABELS = {
    logging.DEBUG: "DEBUG",
    logging.INFO: "INFO",
    logging.WARNING: "WARN",
    logging.ERROR: "ERROR",
    logging.CRITICAL: "CRIT",
}

_LEVEL_COLORS = {
    logging.DEBUG: "\033[36m",
    logging.WARNING: "\033[33m",
    logging.ERROR: "\033[31m",
    logging.CRITICAL: "\033[35m",
}

_RESET = "\033[0m"


def _enable_windows_ansi() -> None:
    """Enable ANSI escape sequence rendering on Windows consoles."""
    if sys.platform != "win32":
        return
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        for handle_id in (-11, -12):  # STD_OUTPUT_HANDLE, STD_ERROR_HANDLE
            handle = kernel32.GetStdHandle(handle_id)
            mode = ctypes.c_uint32()
            if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
                kernel32.SetConsoleMode(
                    handle, mode.value | 0x0004
                )  # ENABLE_VIRTUAL_TERMINAL_PROCESSING
    except Exception:
        pass


class ColorFormatter(logging.Formatter):
    """Formats logs as: 2026-12-23 23:41:33.525 [INFO] logger: message with level colors."""

    def __init__(self, use_color: bool = True) -> None:
        super().__init__(datefmt="%Y-%m-%d %H:%M:%S")
        self.use_color = use_color

    def format(self, record: logging.LogRecord) -> str:
        ts = f"{self.formatTime(record, self.datefmt)}.{int(record.msecs):03d}"
        label = _LEVEL_LABELS.get(record.levelno, record.levelname)
        message = record.getMessage()
        if record.exc_info:
            message = f"{message}\n{self.formatException(record.exc_info)}"
        if self.use_color:
            color = _LEVEL_COLORS.get(record.levelno, "")
            if color:
                return f"{ts} {color}[{label}]{_RESET} {record.name}: {message}"
        return f"{ts} [{label}] {record.name}: {message}"


def _configure_logging(level_name: str) -> None:
    _enable_windows_ansi()
    level = getattr(logging, level_name.upper(), logging.INFO)
    use_color = sys.stderr.isatty() or sys.stdout.isatty()
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(ColorFormatter(use_color=use_color))
    root = logging.getLogger()
    root.handlers.clear()
    root.addHandler(handler)
    root.setLevel(level)


def create_server(config: AppConfig) -> tuple[FastMCP, ProcessManager]:
    """Build the FastMCP server with built-in dev/review/debug tools and mounted downstream MCPs."""
    sandbox = WorkspaceSandbox(
        config.workspaces,
        ignore_dirs=config.ignore_dirs,
        active_workspace=config.active_workspace,
        permissions=config.permissions,
        config_path=config.config_path,
    )
    mcp = FastMCP(
        name=config.server.name,
        instructions=(
            "Unified local development gateway providing code reading, editing, search, "
            "git review, shell/debug execution, and any mounted downstream MCP servers "
            "(such as IDA Pro MCP) under one endpoint."
        ),
    )

    register_fs_tools(mcp, sandbox, config.limits)
    pm = register_exec_tools(mcp, sandbox, config.limits)
    mount_backends(mcp, config.mcp_servers)
    return mcp, pm


def create_asgi_app(
    config: AppConfig, *, require_auth: bool = True
) -> tuple[Any, FastMCP, ProcessManager]:
    """Create the ASGI app wrapped with OAuth 2.1 / Bearer auth, CORS, and SSE proxy headers."""
    if require_auth and is_placeholder_token(config.server.auth_token):
        raise ValueError(
            "Refusing to start without a valid auth token. "
            "Set `server.auth_token` in config.toml or the `ONLYMCP_AUTH_TOKEN` environment variable "
            '(generate one with: python -c "import secrets; print(secrets.token_urlsafe(32))"), '
            "or pass `--no-auth` for local-only testing."
        )

    mcp, pm = create_server(config)
    base_app = mcp.http_app(
        path=config.server.path,
        stateless_http=config.server.stateless_http,
        transport="streamable-http",
        # Behind ngrok / reverse proxies, the Host header is the public tunnel domain.
        # Authentication is enforced by GatewaySecurityMiddleware.
        host_origin_protection=False,
    )

    auth_token = config.server.auth_token if require_auth else ""
    oauth_server: OAuthServer | None = None
    if require_auth and config.oauth.enabled:
        state_dir = config.config_path.parent if config.config_path else Path.cwd()
        oauth_server = OAuthServer(
            admin_token=auth_token,
            mcp_path=config.server.path,
            client_id=config.oauth.client_id,
            client_secret=config.oauth.client_secret or auth_token,
            access_token_ttl=config.oauth.access_token_ttl,
            public_url=config.oauth.public_url or config.server.public_url,
            require_token_on_authorize=config.oauth.require_token_on_authorize,
            allow_dcr=config.oauth.allow_dcr,
            state_file=state_dir / ".oauth_state.json",
        )
    wrapped = GatewaySecurityMiddleware(
        base_app,
        auth_token=auth_token,
        oauth=oauth_server,
        cors_origins=config.server.cors_origins,
    )
    return wrapped, mcp, pm


def _resolve_config_path(explicit: str | None) -> Path:
    if explicit:
        return Path(explicit).expanduser().resolve()
    for candidate in (Path("config.toml"), Path("config.local.toml")):
        if candidate.exists():
            return candidate.resolve()
    return Path("config.toml").resolve()


def _match_workspace(workspaces: list[Path], target: str) -> Path | None:
    """Match a workspace by 1-based index, directory name, or resolved path."""
    t = target.strip()
    if t.isdigit():
        idx = int(t) - 1
        if 0 <= idx < len(workspaces):
            return workspaces[idx]
    for w in workspaces:
        if w.name.lower() == t.lower():
            return w
    candidate = Path(t).expanduser().resolve()
    for w in workspaces:
        if w == candidate:
            return w
    return None


def _cmd_workspace(args: list[str], config_path: Path) -> int:
    parser = argparse.ArgumentParser(
        prog="onlymcp workspace",
        description="Manage allowed workspaces and switch active workspace.",
    )
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("list", help="List allowed workspaces and show the active one")
    p_add = sub.add_parser("add", help="Add a directory to allowed workspaces")
    p_add.add_argument("path", help="Directory path to allow")
    p_add.add_argument(
        "--use", action="store_true", help="Also set it as the active workspace"
    )
    p_rm = sub.add_parser(
        "remove", help="Remove a workspace by index, folder name, or path"
    )
    p_rm.add_argument("target", help="Index (1-based), folder name, or path")
    p_use = sub.add_parser(
        "use", help="Switch the active workspace (hot-reloaded by running server)"
    )
    p_use.add_argument("target", help="Index (1-based), folder name, or path")
    parsed = parser.parse_args(args)

    cfg = load_config(config_path if config_path.exists() else None)
    workspaces = list(cfg.workspaces)
    active = cfg.active_workspace or workspaces[0]

    if parsed.action == "list":
        print(f"Config: {config_path}")
        for idx, w in enumerate(workspaces, start=1):
            marker = "  [ACTIVE]" if w == active else ""
            print(f"  {idx}. {w}{marker}")
        return 0

    if parsed.action == "add":
        new_path = Path(parsed.path).expanduser().resolve()
        if not new_path.exists() or not new_path.is_dir():
            print(f"Error: directory does not exist: {new_path}", file=sys.stderr)
            return 1
        if new_path not in workspaces:
            workspaces.append(new_path)
        new_active = new_path if parsed.use else active

        def updater(raw: dict[str, Any]) -> None:
            raw["workspaces"] = [str(w) for w in workspaces]
            raw["active_workspace"] = str(new_active)

        update_config_file(config_path, updater)
        print(f"Added workspace: {new_path}")
        if parsed.use:
            print(f"Active workspace switched to: {new_active}")
        return 0

    if parsed.action == "remove":
        match = _match_workspace(workspaces, parsed.target)
        if not match:
            print(f"Error: workspace '{parsed.target}' not found.", file=sys.stderr)
            return 1
        if len(workspaces) == 1:
            print("Error: cannot remove the last remaining workspace.", file=sys.stderr)
            return 1
        workspaces.remove(match)
        new_active = workspaces[0] if active == match else active

        def updater(raw: dict[str, Any]) -> None:
            raw["workspaces"] = [str(w) for w in workspaces]
            raw["active_workspace"] = str(new_active)

        update_config_file(config_path, updater)
        print(f"Removed workspace: {match}")
        print(f"Active workspace: {new_active}")
        return 0

    if parsed.action == "use":
        match = _match_workspace(workspaces, parsed.target)
        if not match:
            print(
                f"Error: workspace '{parsed.target}' is not in allowed workspaces. "
                "Add it first with: python -m src ws add <path>",
                file=sys.stderr,
            )
            return 1

        def updater(raw: dict[str, Any]) -> None:
            raw["workspaces"] = [str(w) for w in workspaces]
            raw["active_workspace"] = str(match)

        update_config_file(config_path, updater)
        print(f"Active workspace switched to: {match}")
        print("(Running onlymcp server will hot-reload automatically.)")
        return 0

    return 1


def _cmd_perms(args: list[str], config_path: Path) -> int:
    parser = argparse.ArgumentParser(
        prog="onlymcp perms", description="Manage workspace permission level."
    )
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("status", help="Show current permission settings")
    p_set = sub.add_parser("set", help="Set permission mode")
    p_set.add_argument(
        "mode",
        choices=("read-only", "workspace", "full-access", "read_only", "full_access"),
        metavar="read-only|workspace|full-access",
        help="Permission mode",
    )
    p_set.add_argument(
        "--i-know-what-i-am-doing",
        action="store_true",
        help="Required confirmation flag to enable dangerous full-access mode",
    )
    parsed = parser.parse_args(args)

    cfg = load_config(config_path if config_path.exists() else None)
    p = cfg.permissions

    if parsed.action == "status":
        print(f"Config: {config_path}")
        print(f"Configured mode: {p.mode.replace('_', '-')}")
        print(f"Effective mode:  {p.effective_mode.replace('_', '-')}")
        print(f"Dangerous full-access allowed: {p.allow_dangerous_full_access}")
        print(
            f"Capabilities: write={p.can_write()} delete={p.can_delete()} "
            f"exec={p.can_exec()} process={p.can_manage_process()}"
        )
        return 0

    if parsed.action == "set":
        mode = parsed.mode.replace("-", "_")
        if mode == "full_access" and not parsed.i_know_what_i_am_doing:
            print(
                "REFUSED: 'full-access' is DANGEROUS because it disables workspace path restrictions.\n"
                "If you truly understand the risk, re-run with: --i-know-what-i-am-doing",
                file=sys.stderr,
            )
            return 2

        def updater(raw: dict[str, Any]) -> None:
            perms = dict(raw.get("permissions") or {})
            perms["mode"] = mode
            perms["allow_dangerous_full_access"] = bool(
                mode == "full_access" and parsed.i_know_what_i_am_doing
            )
            raw["permissions"] = perms

        update_config_file(config_path, updater)
        if mode == "full_access":
            print(
                "[WARNING][DANGER] Enabled FULL ACCESS mode — workspace sandbox is DISABLED."
            )
        else:
            print(f"Permission mode set to: {mode} (dangerous full_access disabled).")
        print("(Running onlymcp server will hot-reload automatically.)")
        return 0

    return 1


def _split_console_command(text: str, *, posix: bool | None = None) -> list[str]:
    """Split an interactive console command line, preserving Windows backslashes."""
    use_posix = (sys.platform != "win32") if posix is None else posix
    tokens = shlex.split(text, posix=use_posix)
    if not use_posix:
        cleaned: list[str] = []
        for token in tokens:
            if len(token) >= 2 and token[0] == token[-1] and token[0] in ('"', "'"):
                token = token[1:-1]
            cleaned.append(token)
        return cleaned
    return tokens


def _start_interactive_console(
    uv_server: uvicorn.Server,
    config_path: Path,
    url: str,
) -> None:
    """Run a lightweight interactive command loop in a daemon thread while the server is running."""
    if not sys.stdin or not sys.stdin.isatty():
        return

    def _print_help() -> None:
        print(
            "\nInteractive commands (hot-reloaded automatically):\n"
            "  ws list | add <PATH> [--use] | use <ID|NAME|PATH> | remove <ID|NAME|PATH>\n"
            "  perms status | set <read-only|workspace>\n"
            "  perms set full-access --i-know-what-i-am-doing\n"
            "  status                Show active workspace & permission mode\n"
            "  help                  Show this help\n"
            "  exit / quit           Stop the server cleanly\n"
        )

    def _loop() -> None:
        logger.info("Interactive console ready. Type 'help' for runtime commands.")
        while not uv_server.should_exit:
            try:
                line = input()
            except EOFError:
                break
            except KeyboardInterrupt:
                uv_server.should_exit = True
                break

            text = line.strip()
            if not text:
                continue
            try:
                tokens = _split_console_command(text)
            except ValueError as exc:
                print(f"Parse error: {exc}")
                continue

            cmd = tokens[0].lower()
            rest = tokens[1:]

            if cmd in ("exit", "quit"):
                logger.info("Shutting down onlymcp...")
                uv_server.should_exit = True
                break
            if cmd in ("help", "?"):
                _print_help()
                continue
            if cmd == "status":
                try:
                    c = load_config(config_path if config_path.exists() else None)
                    print(
                        f"URL: {url}\n"
                        f"Active workspace: {c.active_workspace}\n"
                        f"Permission mode:  {c.permissions.effective_mode.replace('_', '-')}"
                    )
                except Exception as exc:
                    print(f"Error reading status: {exc}")
                continue
            if cmd in ("ws", "workspace"):
                try:
                    _cmd_workspace(rest, config_path)
                except SystemExit:
                    pass
                continue
            if cmd == "perms":
                try:
                    _cmd_perms(rest, config_path)
                except SystemExit:
                    pass
                continue

            print(f"Unknown command: '{cmd}'. Type 'help' for available commands.")

    thread = threading.Thread(target=_loop, name="onlymcp-console", daemon=True)
    thread.start()


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="onlymcp",
        description="Unified cross-platform MCP gateway with built-in dev tools and custom MCP proxying.",
    )
    parser.add_argument(
        "-c",
        "--config",
        default=None,
        help="Path to TOML config file (default: ./config.toml if present)",
    )
    parser.add_argument(
        "--host", default=None, help="Override bind host (default: 127.0.0.1)"
    )
    parser.add_argument(
        "--port", type=int, default=None, help="Override bind port (default: 7739)"
    )
    parser.add_argument(
        "--path",
        default=None,
        help="Override Streamable HTTP endpoint path (default: /mcp)",
    )
    parser.add_argument(
        "--workspace",
        action="append",
        dest="workspaces",
        default=None,
        help="Add/override allowed workspace root directory (repeatable)",
    )
    parser.add_argument(
        "--active-workspace",
        default=None,
        help="Select active workspace by index, folder name, or path",
    )
    parser.add_argument(
        "--permission-mode",
        choices=("read-only", "workspace", "full-access", "read_only", "full_access"),
        metavar="read-only|workspace|full-access",
        default=None,
        help="Override permission mode (default from config: workspace)",
    )
    parser.add_argument(
        "--i-know-what-i-am-doing",
        action="store_true",
        help="Explicitly unlock dangerous full_access mode (disables workspace path sandbox)",
    )
    parser.add_argument(
        "--no-auth",
        action="store_true",
        help="Disable Bearer token authentication (for local debugging only!)",
    )
    parser.add_argument(
        "--log-level",
        default="INFO",
        help="Logging level (DEBUG, INFO, WARNING, ERROR)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)

    # Lightweight CLI subcommands: `ws` / `workspace` and `perms`
    if raw_argv and raw_argv[0] in ("ws", "workspace", "perms"):
        cmd = raw_argv[0]
        rest = raw_argv[1:]
        explicit_cfg: str | None = None
        if "-c" in rest:
            i = rest.index("-c")
            if i + 1 < len(rest):
                explicit_cfg = rest[i + 1]
                del rest[i : i + 2]
        elif "--config" in rest:
            i = rest.index("--config")
            if i + 1 < len(rest):
                explicit_cfg = rest[i + 1]
                del rest[i : i + 2]
        cfg_path = _resolve_config_path(explicit_cfg)
        if cmd in ("ws", "workspace"):
            return _cmd_workspace(rest, cfg_path)
        return _cmd_perms(rest, cfg_path)

    parser = _build_arg_parser()
    args = parser.parse_args(raw_argv)

    _configure_logging(args.log_level)

    try:
        config_arg = args.config
        generated_token: str | None = None
        if config_arg is None and not args.no_auth:
            boot_path, generated_token = ensure_default_config()
            config_arg = str(boot_path)
        config = load_config(config_arg)
        if generated_token:
            logger.info("First run: created %s with a random auth_token.", config.config_path)
            logger.info("Generated auth_token (Client secret): %s", generated_token)
            logger.info("Tip: keep config.toml private (already ignored by .gitignore).")
    except Exception as exc:
        logger.error("Failed to load config: %s", exc)
        return 1

    if args.host:
        config.server.host = args.host
    if args.port:
        config.server.port = args.port
    if args.path:
        config.server.path = args.path if args.path.startswith("/") else "/" + args.path
    if args.workspaces:
        config.workspaces = [Path(w).expanduser().resolve() for w in args.workspaces]
        config.active_workspace = config.workspaces[0]
    if args.active_workspace:
        match = _match_workspace(config.workspaces, args.active_workspace)
        if not match:
            logger.error(
                "Active workspace '%s' is not in allowed workspaces: %s",
                args.active_workspace,
                config.workspaces,
            )
            return 2
        config.active_workspace = match
    if args.permission_mode:
        config.permissions.mode = args.permission_mode.replace("-", "_")
    if args.i_know_what_i_am_doing:
        config.permissions.allow_dangerous_full_access = True

    if (
        config.permissions.mode == "full_access"
        and not config.permissions.allow_dangerous_full_access
    ):
        logger.warning(
            "DANGEROUS 'full_access' mode was requested WITHOUT allow_dangerous_full_access=true; "
            "falling back safely to 'workspace' mode."
        )

    try:
        app, _mcp, pm = create_asgi_app(config, require_auth=not args.no_auth)
    except ValueError as exc:
        logger.error("%s", exc)
        return 2

    ws_str = ", ".join(str(w) for w in config.workspaces)
    auth_mode = (
        "DISABLED (--no-auth)"
        if args.no_auth
        else (
            f"OAuth 2.1 + Bearer Token (client_id={config.oauth.client_id})"
            if config.oauth.enabled
            else "Bearer Token enabled"
        )
    )
    logger.info(
        "Starting onlymcp on http://%s:%d%s",
        config.server.host,
        config.server.port,
        config.server.path,
    )
    logger.info(
        "Auth: %s | Permission mode: %s", auth_mode, config.permissions.effective_mode
    )
    if config.permissions.is_full_access_active:
        logger.warning(
            "[DANGER] FULL ACCESS MODE ENABLED — WORKSPACE PATH SANDBOX IS DISABLED!"
        )
    logger.info("Active workspace: %s | Allowed: %s", config.active_workspace, ws_str)
    logger.info(
        "Health check: http://%s:%d/healthz", config.server.host, config.server.port
    )

    url = f"http://{config.server.host}:{config.server.port}{config.server.path}"
    uv_config = uvicorn.Config(
        app,
        host=config.server.host,
        port=config.server.port,
        log_level=args.log_level.lower(),
        log_config=None,  # Reuse our ColorFormatter root handler
    )
    uv_server = uvicorn.Server(uv_config)
    cfg_path = config.config_path or _resolve_config_path(args.config)
    _start_interactive_console(uv_server, cfg_path, url)

    try:
        uv_server.run()
    except KeyboardInterrupt:
        pass
    finally:
        pm.kill_all()
    return 0


if __name__ == "__main__":
    sys.exit(main())
