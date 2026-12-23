from __future__ import annotations

import os
import secrets
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import tomlkit

DEFAULT_IGNORE_DIRS = [
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    "dist",
    "build",
    ".idea",
    ".vscode",
]

PLACEHOLDER_TOKENS = {
    "",
    "CHANGE_ME",
    "CHANGE_ME_TO_A_RANDOM_TOKEN",
    "CHANGE_ME_TO_A_STRONG_RANDOM_TOKEN",
}


@dataclass
class OAuthConfig:
    enabled: bool = True
    client_id: str = "onlymcp"
    client_secret: str = ""
    access_token_ttl: int = 86400
    public_url: str = ""
    require_token_on_authorize: bool = False
    allow_dcr: bool = False


@dataclass
class ServerConfig:
    name: str = "onlymcp"
    host: str = "127.0.0.1"
    port: int = 7739
    path: str = "/mcp"
    auth_token: str = ""
    public_url: str = ""
    stateless_http: bool = True
    cors_origins: list[str] = field(default_factory=lambda: ["*"])


VALID_PERMISSION_MODES = ("read_only", "workspace", "full_access")


@dataclass
class PermissionsConfig:
    mode: str = "workspace"  # read_only | workspace | full_access
    allow_dangerous_full_access: bool = False
    allow_write: bool = True
    allow_delete: bool = True
    allow_exec: bool = True
    allow_process: bool = True

    def __post_init__(self) -> None:
        self.mode = self.mode.lower().strip().replace("-", "_")
        if self.mode not in VALID_PERMISSION_MODES:
            raise ValueError(
                f"Invalid permissions.mode '{self.mode}'. Expected one of: read-only, workspace, full-access."
            )

    @property
    def is_full_access_active(self) -> bool:
        """Full access is only active when BOTH mode='full_access' AND allow_dangerous_full_access=True."""
        return self.mode == "full_access" and self.allow_dangerous_full_access

    @property
    def effective_mode(self) -> str:
        if self.mode == "full_access" and not self.allow_dangerous_full_access:
            return "workspace"
        return self.mode

    def can_write(self) -> bool:
        return self.effective_mode != "read_only" and self.allow_write

    def can_delete(self) -> bool:
        return self.effective_mode != "read_only" and self.allow_delete

    def can_exec(self) -> bool:
        return self.effective_mode != "read_only" and self.allow_exec

    def can_manage_process(self) -> bool:
        return self.effective_mode != "read_only" and self.allow_process


@dataclass
class LimitsConfig:
    max_read_lines: int = 500
    max_output_chars: int = 20000
    default_command_timeout: int = 30
    max_command_timeout: int = 300
    max_search_results: int = 100


@dataclass
class MCPBackendConfig:
    name: str
    enabled: bool = True
    transport: str = "streamable-http"  # streamable-http | sse | stdio
    prefix: str = ""
    optional: bool = True
    # HTTP / SSE
    url: str | None = None
    headers: dict[str, str] = field(default_factory=dict)
    # stdio
    command: str | None = None
    args: list[str] = field(default_factory=list)
    env: dict[str, str] = field(default_factory=dict)
    cwd: str | None = None
    # Tool filtering
    include_tools: list[str] = field(default_factory=list)
    exclude_tools: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not self.prefix:
            self.prefix = self.name
        self.transport = self.transport.lower().strip()
        if self.transport == "http":
            self.transport = "streamable-http"


@dataclass
class AppConfig:
    server: ServerConfig = field(default_factory=ServerConfig)
    oauth: OAuthConfig = field(default_factory=OAuthConfig)
    permissions: PermissionsConfig = field(default_factory=PermissionsConfig)
    workspaces: list[Path] = field(default_factory=lambda: [Path.cwd().resolve()])
    active_workspace: Path | None = None
    limits: LimitsConfig = field(default_factory=LimitsConfig)
    ignore_dirs: list[str] = field(default_factory=lambda: list(DEFAULT_IGNORE_DIRS))
    mcp_servers: dict[str, MCPBackendConfig] = field(default_factory=dict)
    config_path: Path | None = None


def _parse_backend(name: str, raw: dict[str, Any]) -> MCPBackendConfig:
    transport = raw.get("transport")
    if not transport:
        if raw.get("command"):
            transport = "stdio"
        elif raw.get("url"):
            url_str = str(raw["url"])
            transport = "sse" if url_str.rstrip("/").endswith("/sse") else "streamable-http"
        else:
            transport = "streamable-http"

    return MCPBackendConfig(
        name=name,
        enabled=bool(raw.get("enabled", True)),
        transport=str(transport),
        prefix=str(raw.get("prefix", name)),
        optional=bool(raw.get("optional", True)),
        url=raw.get("url"),
        headers={str(k): str(v) for k, v in (raw.get("headers") or {}).items()},
        command=raw.get("command"),
        args=[str(a) for a in (raw.get("args") or [])],
        env={str(k): str(v) for k, v in (raw.get("env") or {}).items()},
        cwd=raw.get("cwd"),
        include_tools=[str(t) for t in (raw.get("include_tools") or [])],
        exclude_tools=[str(t) for t in (raw.get("exclude_tools") or [])],
    )


def _normalize_path(path_value: str) -> str:
    p = path_value.strip()
    if not p.startswith("/"):
        p = "/" + p
    return p


def load_config(config_path: str | Path | None = None) -> AppConfig:
    """Load configuration from TOML file (if present) and apply environment variable overrides."""
    resolved_path: Path | None = None
    raw: dict[str, Any] = {}

    if config_path is not None:
        p = Path(config_path).expanduser().resolve()
        if not p.exists():
            raise FileNotFoundError(f"Config file not found: {p}")
        resolved_path = p
    else:
        for candidate in (Path("config.toml"), Path("config.local.toml")):
            if candidate.exists():
                resolved_path = candidate.resolve()
                break

    if resolved_path is not None:
        text = resolved_path.read_text(encoding="utf-8")
        loaded = tomllib.loads(text) if text.strip() else {}
        if not isinstance(loaded, dict):
            raise ValueError(f"Invalid config format in {resolved_path}: expected a TOML table.")
        raw = loaded

    base_dir = resolved_path.parent if resolved_path else Path.cwd().resolve()

    srv_raw = raw.get("server") or {}
    server = ServerConfig(
        name=str(srv_raw.get("name", "onlymcp")),
        host=str(os.getenv("ONLYMCP_HOST", srv_raw.get("host", "127.0.0.1"))),
        port=int(os.getenv("ONLYMCP_PORT", srv_raw.get("port", 7739))),
        path=_normalize_path(str(os.getenv("ONLYMCP_PATH", srv_raw.get("path", "/mcp")))),
        auth_token=str(os.getenv("ONLYMCP_AUTH_TOKEN", srv_raw.get("auth_token", ""))).strip(),
        public_url=str(os.getenv("ONLYMCP_PUBLIC_URL", srv_raw.get("public_url", ""))).strip().rstrip("/"),
        stateless_http=bool(srv_raw.get("stateless_http", True)),
        cors_origins=[str(o) for o in (srv_raw.get("cors_origins") or ["*"])],
    )

    oauth_raw = raw.get("oauth") or {}
    oauth = OAuthConfig(
        enabled=bool(oauth_raw.get("enabled", True)),
        client_id=str(os.getenv("ONLYMCP_OAUTH_CLIENT_ID", oauth_raw.get("client_id", "onlymcp"))).strip() or "onlymcp",
        client_secret=str(os.getenv("ONLYMCP_OAUTH_CLIENT_SECRET", oauth_raw.get("client_secret", ""))).strip(),
        access_token_ttl=int(oauth_raw.get("access_token_ttl", 86400)),
        public_url=str(os.getenv("ONLYMCP_PUBLIC_URL", oauth_raw.get("public_url", server.public_url))).strip().rstrip("/"),
        require_token_on_authorize=bool(oauth_raw.get("require_token_on_authorize", False)),
        allow_dcr=bool(oauth_raw.get("allow_dcr", False)),
    )

    ws_env = os.getenv("ONLYMCP_WORKSPACES")
    if ws_env:
        ws_entries = [item.strip() for item in ws_env.split(os.pathsep) if item.strip()]
    else:
        ws_entries = [str(w) for w in (raw.get("workspaces") or ["."])]

    workspaces: list[Path] = []
    for entry in ws_entries:
        p = Path(entry).expanduser()
        if not p.is_absolute():
            p = (base_dir / p).resolve()
        else:
            p = p.resolve()
        if p not in workspaces:
            workspaces.append(p)
    if not workspaces:
        workspaces = [Path.cwd().resolve()]

    active_ws_raw = os.getenv("ONLYMCP_ACTIVE_WORKSPACE", raw.get("active_workspace", ""))
    active_workspace: Path | None = None
    if active_ws_raw and str(active_ws_raw).strip():
        ap = Path(str(active_ws_raw).strip()).expanduser()
        active_workspace = ap.resolve() if ap.is_absolute() else (base_dir / ap).resolve()
        if active_workspace not in workspaces:
            active_workspace = workspaces[0]
    else:
        active_workspace = workspaces[0]

    perm_raw = raw.get("permissions") or {}
    perm_mode = str(os.getenv("ONLYMCP_PERMISSION_MODE", perm_raw.get("mode", "workspace"))).strip()
    dangerous_env = os.getenv("ONLYMCP_ALLOW_DANGEROUS_FULL_ACCESS")
    if dangerous_env is not None:
        allow_dangerous = dangerous_env.strip().lower() in ("1", "true", "yes", "on")
    else:
        allow_dangerous = bool(perm_raw.get("allow_dangerous_full_access", False))
    permissions = PermissionsConfig(
        mode=perm_mode,
        allow_dangerous_full_access=allow_dangerous,
        allow_write=bool(perm_raw.get("allow_write", True)),
        allow_delete=bool(perm_raw.get("allow_delete", True)),
        allow_exec=bool(perm_raw.get("allow_exec", True)),
        allow_process=bool(perm_raw.get("allow_process", True)),
    )

    lim_raw = raw.get("limits") or {}
    limits = LimitsConfig(
        max_read_lines=int(lim_raw.get("max_read_lines", 500)),
        max_output_chars=int(lim_raw.get("max_output_chars", 20000)),
        default_command_timeout=int(lim_raw.get("default_command_timeout", 30)),
        max_command_timeout=int(lim_raw.get("max_command_timeout", 300)),
        max_search_results=int(lim_raw.get("max_search_results", 100)),
    )

    ignore_dirs = [str(d) for d in (raw.get("ignore_dirs") or DEFAULT_IGNORE_DIRS)]

    servers_raw = raw.get("mcp_servers") or raw.get("mcpServers") or {}
    mcp_servers: dict[str, MCPBackendConfig] = {}
    if isinstance(servers_raw, dict):
        for name, cfg in servers_raw.items():
            if isinstance(cfg, dict):
                mcp_servers[str(name)] = _parse_backend(str(name), cfg)

    return AppConfig(
        server=server,
        oauth=oauth,
        permissions=permissions,
        workspaces=workspaces,
        active_workspace=active_workspace,
        limits=limits,
        ignore_dirs=ignore_dirs,
        mcp_servers=mcp_servers,
        config_path=resolved_path,
    )


def update_config_file(config_path: Path, updater: Any) -> dict[str, Any]:
    """Load a TOML config file (preserving comments via tomlkit), apply `updater(doc)`, and write it back."""
    if config_path.exists():
        doc = tomlkit.parse(config_path.read_text(encoding="utf-8"))
    else:
        doc = tomlkit.document()
    updater(doc)
    config_path.write_text(tomlkit.dumps(doc), encoding="utf-8")
    return dict(doc)


def is_placeholder_token(token: str) -> bool:
    return token.strip() in PLACEHOLDER_TOKENS


def ensure_default_config(target_path: Path | None = None) -> tuple[Path, str | None]:
    """Create `config.toml` with a freshly generated random auth_token if no config exists yet.

    Returns (config_path, generated_token_or_None).
    """
    if target_path is not None:
        cfg_path = target_path.expanduser().resolve()
        if cfg_path.exists():
            return cfg_path, None
    else:
        for candidate in (Path("config.toml"), Path("config.local.toml")):
            if candidate.exists():
                return candidate.resolve(), None
        cfg_path = Path("config.toml").resolve()

    token = secrets.token_urlsafe(32)
    template_candidates = [
        cfg_path.parent / "config.example.toml",
        Path(__file__).resolve().parent.parent / "config.example.toml",
    ]
    template_text: str | None = None
    for cand in template_candidates:
        if cand.exists():
            template_text = cand.read_text(encoding="utf-8")
            break

    if template_text is not None:
        content = template_text
        for placeholder in sorted((p for p in PLACEHOLDER_TOKENS if p), key=len, reverse=True):
            content = content.replace(placeholder, token)
    else:
        doc = tomlkit.document()
        doc["workspaces"] = ["."]
        doc["active_workspace"] = "."
        doc["server"] = {
            "name": "onlymcp",
            "host": "127.0.0.1",
            "port": 7739,
            "path": "/mcp",
            "auth_token": token,
            "stateless_http": True,
            "cors_origins": ["*"],
        }
        doc["oauth"] = {
            "enabled": True,
            "client_id": "onlymcp",
            "client_secret": "",
            "access_token_ttl": 86400,
            "require_token_on_authorize": False,
            "allow_dcr": False,
        }
        doc["permissions"] = {
            "mode": "workspace",
            "allow_dangerous_full_access": False,
        }
        doc["mcp_servers"] = {}
        content = tomlkit.dumps(doc)

    cfg_path.write_text(content, encoding="utf-8")
    return cfg_path, token
