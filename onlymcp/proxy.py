from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any

from fastmcp import FastMCP
from fastmcp.client.transports import SSETransport, StdioTransport, StreamableHttpTransport
from fastmcp.server import create_proxy

from .config import MCPBackendConfig

logger = logging.getLogger("onlymcp.proxy")


@dataclass
class MountedBackend:
    config: MCPBackendConfig
    status: str  # "mounted" | "disabled" | "error"
    detail: str = ""


def _build_transport(cfg: MCPBackendConfig) -> Any:
    if cfg.transport == "streamable-http":
        if not cfg.url:
            raise ValueError(f"Backend '{cfg.name}' uses streamable-http but has no 'url' configured.")
        return StreamableHttpTransport(
            url=cfg.url,
            headers=cfg.headers or None,
        )
    if cfg.transport == "sse":
        if not cfg.url:
            raise ValueError(f"Backend '{cfg.name}' uses sse but has no 'url' configured.")
        return SSETransport(
            url=cfg.url,
            headers=cfg.headers or None,
        )
    if cfg.transport == "stdio":
        if not cfg.command:
            raise ValueError(f"Backend '{cfg.name}' uses stdio but has no 'command' configured.")
        return StdioTransport(
            command=cfg.command,
            args=cfg.args,
            env=cfg.env or None,
            cwd=cfg.cwd,
        )
    raise ValueError(
        f"Backend '{cfg.name}' has unsupported transport '{cfg.transport}'. "
        "Supported: 'streamable-http', 'sse', 'stdio'."
    )


def _apply_tool_filters(proxy: FastMCP, cfg: MCPBackendConfig) -> None:
    """Apply exclude_tools / include_tools filters on the mounted proxy server."""
    if cfg.exclude_tools:
        proxy.disable(names=set(cfg.exclude_tools), components={"tool"})
    if cfg.include_tools:
        # Disable all tools first, then explicitly enable only the allowlist
        proxy.disable(components={"tool"})
        proxy.enable(names=set(cfg.include_tools), components={"tool"})


def mount_backends(mcp: FastMCP, backends: dict[str, MCPBackendConfig]) -> list[MountedBackend]:
    """Mount all configured downstream MCP servers onto the gateway using FastMCP proxies."""
    mounted: list[MountedBackend] = []

    for name, cfg in backends.items():
        if not cfg.enabled:
            mounted.append(MountedBackend(config=cfg, status="disabled", detail="enabled=false in config"))
            logger.info("Backend '%s' is disabled.", name)
            continue

        try:
            transport = _build_transport(cfg)
            proxy = create_proxy(transport, name=f"proxy-{name}")
            _apply_tool_filters(proxy, cfg)
            mcp.mount(proxy, namespace=cfg.prefix)
            target_desc = cfg.url if cfg.url else f"{cfg.command} {' '.join(cfg.args)}".strip()
            mounted.append(
                MountedBackend(
                    config=cfg,
                    status="mounted",
                    detail=f"{cfg.transport} -> {target_desc} (namespace='{cfg.prefix}')",
                )
            )
            logger.info("Mounted backend '%s' as namespace '%s' (%s).", name, cfg.prefix, target_desc)
        except Exception as exc:
            if not cfg.optional:
                raise
            logger.warning("Optional backend '%s' failed to mount: %s", name, exc)
            mounted.append(MountedBackend(config=cfg, status="error", detail=str(exc)))

    @mcp.tool(
        annotations={
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        }
    )
    async def gateway_status() -> str:
        """Show configured downstream MCP backends and currently available tool counts."""
        lines = ["onlymcp Gateway Status", "======================"]
        if not mounted:
            lines.append("Downstream backends: (none configured)")
        else:
            lines.append("Downstream backends:")
            for item in mounted:
                opt = "optional" if item.config.optional else "required"
                filt = ""
                if item.config.include_tools:
                    filt = f" include={item.config.include_tools}"
                elif item.config.exclude_tools:
                    filt = f" exclude={item.config.exclude_tools}"
                lines.append(
                    f"  - {item.config.name} [{item.status}] ({opt}) {item.detail}{filt}"
                )

        try:
            tools = await mcp.list_tools()
            lines.append(f"\nTotal advertised tools: {len(tools)}")
        except Exception as exc:
            lines.append(f"\nNote: could not enumerate all downstream tools right now ({exc}).")
            lines.append("Tip: if a desktop backend (like IDA Pro) is closed, open it and retry.")

        return "\n".join(lines)

    return mounted
