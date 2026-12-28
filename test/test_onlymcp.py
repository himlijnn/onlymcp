from __future__ import annotations

import asyncio
import sys
from pathlib import Path

import pytest
from fastmcp import FastMCP
from fastmcp.client import Client
from starlette.testclient import TestClient

from onlymcp.config import AppConfig, MCPBackendConfig, OAuthConfig, ServerConfig, load_config
from onlymcp.sandbox import WorkspaceSandbox, truncate_text
from onlymcp.server import create_asgi_app, create_server


def _make_config(tmp_path: Path, **overrides) -> AppConfig:
    server = overrides.pop(
        "server",
        ServerConfig(auth_token="test-secret-token-123", path="/mcp"),
    )
    return AppConfig(
        server=server,
        workspaces=[tmp_path],
        **overrides,
    )


def test_sandbox_blocks_traversal(tmp_path: Path) -> None:
    sandbox = WorkspaceSandbox([tmp_path])
    inside = sandbox.resolve_path("sub/hello.py")
    assert inside == (tmp_path / "sub/hello.py").resolve()

    with pytest.raises(PermissionError):
        sandbox.resolve_path("../outside.txt")


def test_truncate_text_preserves_head_and_tail() -> None:
    long_text = "A" * 100 + "B" * 100 + "C" * 100
    out = truncate_text(long_text, 100)
    assert "truncated 200 chars" in out
    assert out.startswith("A")
    assert out.endswith("C")


def test_config_loads_example_toml(tmp_path: Path) -> None:
    example = Path(__file__).resolve().parent.parent / "config.example.toml"
    cfg = load_config(example)
    assert cfg.server.path == "/mcp"
    assert cfg.server.port == 7739
    assert "ida" in cfg.mcp_servers
    assert cfg.mcp_servers["ida"].transport == "streamable-http"


def test_auth_refuses_placeholder_token(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path, server=ServerConfig(auth_token="CHANGE_ME_TO_A_STRONG_RANDOM_TOKEN"))
    with pytest.raises(ValueError, match="Refusing to start"):
        create_asgi_app(cfg, require_auth=True)


def test_http_auth_and_healthz(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    app, _mcp, pm = create_asgi_app(cfg, require_auth=True)
    try:
        with TestClient(app) as client:
            # Health check is public
            r = client.get("/healthz")
            assert r.status_code == 200
            assert r.json() == {"status": "ok"}

            # Missing token -> 401
            r = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize"})
            assert r.status_code == 401

            # Wrong token -> 401
            r = client.post(
                "/mcp",
                headers={"Authorization": "Bearer wrong"},
                json={"jsonrpc": "2.0", "id": 1, "method": "initialize"},
            )
            assert r.status_code == 401

            # OPTIONS preflight -> 204
            r = client.options("/mcp", headers={"Origin": "https://gemini.google.com"})
            assert r.status_code == 204
            assert "access-control-allow-origin" in r.headers
    finally:
        pm.kill_all()


def test_builtin_tools_end_to_end(tmp_path: Path) -> None:
    async def run() -> None:
        cfg = _make_config(tmp_path)
        mcp, pm = create_server(cfg)
        try:
            async with Client(mcp) as client:
                tools = await client.list_tools()
                names = {t.name for t in tools}
                expected = {
                    "list_dir",
                    "read_file",
                    "write_file",
                    "edit_file",
                    "delete_file",
                    "find_files",
                    "search_text",
                    "git_status",
                    "git_diff",
                    "git_log",
                    "run_command",
                    "start_process",
                    "manage_process",
                    "workspace_info",
                    "gateway_status",
                }
                assert expected.issubset(names)

                # Write, read, edit with diff, search, delete
                res = await client.call_tool("write_file", {"path": "demo.py", "content": "def greet():\n    return 'hi'\n"})
                assert "Created demo.py" in res.content[0].text

                res = await client.call_tool("read_file", {"path": "demo.py"})
                assert "1| def greet():" in res.content[0].text

                res = await client.call_tool(
                    "edit_file",
                    {"path": "demo.py", "old_text": "return 'hi'", "new_text": "return 'hello world'"},
                )
                assert "-    return 'hi'" in res.content[0].text
                assert "+    return 'hello world'" in res.content[0].text

                res = await client.call_tool("search_text", {"pattern": "hello world"})
                assert "demo.py:2:" in res.content[0].text

                res = await client.call_tool("find_files", {"pattern": "*.py"})
                assert "demo.py" in res.content[0].text

                # Run command cross-platform
                res = await client.call_tool("run_command", {"command": f'"{sys.executable}" demo.py'})
                assert "exit=0" in res.content[0].text

                # Sandbox rejection
                res = await client.call_tool("read_file", {"path": "../secret.txt"}, raise_on_error=False)
                assert res.is_error

                # Delete file (in workspace mode -> moved to Recycle Bin / Trash)
                res = await client.call_tool("delete_file", {"path": "demo.py"})
                assert "Moved demo.py to Recycle Bin / Trash" in res.content[0].text
                assert not (tmp_path / "demo.py").exists()
        finally:
            pm.kill_all()

    asyncio.run(run())


def test_mount_downstream_stdio_proxy_and_filter(tmp_path: Path) -> None:
    """Verify custom downstream MCPs can be mounted with namespace prefix and exclude_tools."""
    downstream = tmp_path / "dummy_mcp.py"
    downstream.write_text(
        """
from fastmcp import FastMCP
m = FastMCP("dummy")

@m.tool()
def ping(name: str) -> str:
    return f"pong:{name}"

@m.tool()
def dangerous() -> str:
    return "boom"

if __name__ == "__main__":
    m.run()
""",
        encoding="utf-8",
    )

    async def run() -> None:
        cfg = _make_config(
            tmp_path,
            mcp_servers={
                "dummy": MCPBackendConfig(
                    name="dummy",
                    enabled=True,
                    transport="stdio",
                    command=sys.executable,
                    args=[str(downstream)],
                    prefix="dum",
                    optional=False,
                    exclude_tools=["dangerous"],
                )
            },
        )
        mcp, pm = create_server(cfg)
        try:
            async with Client(mcp) as client:
                tools = await client.list_tools()
                names = {t.name for t in tools}
                assert "dum_ping" in names
                assert "dum_dangerous" not in names

                res = await client.call_tool("dum_ping", {"name": "gemini"})
                assert res.content[0].text == "pong:gemini"

                status = await client.call_tool("gateway_status", {})
                assert "dummy [mounted]" in status.content[0].text
        finally:
            pm.kill_all()

    asyncio.run(run())


def test_oauth_discovery_and_full_pkce_flow(tmp_path: Path) -> None:
    import base64
    import hashlib
    from urllib.parse import parse_qs, urlparse

    verifier = "test-pkce-verifier-0123456789abcdefghijklmnopqrstuvwxyz"
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest())
        .rstrip(b"=")
        .decode("ascii")
    )

    cfg = _make_config(
        tmp_path,
        server=ServerConfig(
            auth_token="admin-secret-999",
            path="/mcp",
            public_url="https://faceted-headed-control.ngrok-free.dev",
        ),
        oauth=OAuthConfig(
            enabled=True,
            client_id="onlymcp",
            client_secret="oauth-client-secret-888",
            require_token_on_authorize=True,
        ),
    )
    app, _mcp, pm = create_asgi_app(cfg, require_auth=True)
    try:
        with TestClient(app) as client:
            # 1. Unauth /mcp returns 401 with resource_metadata challenge
            r = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize"})
            assert r.status_code == 401
            assert "resource_metadata=" in r.headers.get("www-authenticate", "")
            assert "/.well-known/oauth-protected-resource" in r.headers["www-authenticate"]

            # 2. Protected resource metadata
            r = client.get("/.well-known/oauth-protected-resource")
            assert r.status_code == 200
            prm = r.json()
            assert prm["resource"] == "https://faceted-headed-control.ngrok-free.dev/mcp"
            assert prm["authorization_servers"] == ["https://faceted-headed-control.ngrok-free.dev"]

            # 3. Authorization server metadata
            r = client.get("/.well-known/oauth-authorization-server")
            assert r.status_code == 200
            asm = r.json()
            assert asm["authorization_endpoint"].endswith("/oauth/authorize")
            assert asm["token_endpoint"].endswith("/oauth/token")
            assert "S256" in asm["code_challenge_methods_supported"]

            # 4. GET /oauth/authorize shows approval form
            redirect_uri = "https://gemini.google.com/oauth/callback"
            r = client.get(
                "/oauth/authorize",
                params={
                    "response_type": "code",
                    "client_id": "onlymcp",
                    "redirect_uri": redirect_uri,
                    "state": "xyz123",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "scope": "mcp",
                },
            )
            assert r.status_code == 200
            assert "Authorize onlymcp Access" in r.text

            # 5. Wrong token rejected on POST /oauth/authorize
            r = client.post(
                "/oauth/authorize",
                data={
                    "client_id": "onlymcp",
                    "redirect_uri": redirect_uri,
                    "state": "xyz123",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "scope": "mcp",
                    "token": "wrong-token",
                },
                follow_redirects=False,
            )
            assert r.status_code == 403

            # 6. Correct admin token redirects with code
            r = client.post(
                "/oauth/authorize",
                data={
                    "client_id": "onlymcp",
                    "redirect_uri": redirect_uri,
                    "state": "xyz123",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "scope": "mcp",
                    "token": "admin-secret-999",
                },
                follow_redirects=False,
            )
            assert r.status_code == 302
            loc = urlparse(r.headers["location"])
            qs = parse_qs(loc.query)
            assert qs["state"] == ["xyz123"]
            code = qs["code"][0]

            # 7. Exchange code for tokens with PKCE verifier + client_secret
            r = client.post(
                "/oauth/token",
                data={
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": redirect_uri,
                    "client_id": "onlymcp",
                    "client_secret": "oauth-client-secret-888",
                    "code_verifier": verifier,
                },
            )
            assert r.status_code == 200
            tokens = r.json()
            assert tokens["token_type"] == "Bearer"
            access_token = tokens["access_token"]
            refresh_token = tokens["refresh_token"]

            # 8. Refresh token works
            r = client.post(
                "/oauth/token",
                data={
                    "grant_type": "refresh_token",
                    "refresh_token": refresh_token,
                    "client_id": "onlymcp",
                    "client_secret": "oauth-client-secret-888",
                },
            )
            assert r.status_code == 200
            assert r.json()["access_token"] != access_token
    finally:
        pm.kill_all()


def test_oauth_static_client_one_click_approve(tmp_path: Path) -> None:
    from urllib.parse import parse_qs, urlparse

    cfg = _make_config(
        tmp_path,
        server=ServerConfig(
            auth_token="admin-secret-999",
            path="/mcp",
            public_url="https://faceted-headed-control.ngrok-free.dev",
        ),
        oauth=OAuthConfig(
            enabled=True,
            client_id="onlymcp",
            client_secret="oauth-client-secret-888",
            require_token_on_authorize=False,
        ),
    )
    app, _mcp, pm = create_asgi_app(cfg, require_auth=True)
    try:
        with TestClient(app) as client:
            redirect_uri = "https://gemini.google.com/oauth/callback"
            # Static client with secret auto-redirects immediately (no extra HTML click)
            r = client.get(
                "/oauth/authorize",
                params={
                    "response_type": "code",
                    "client_id": "onlymcp",
                    "redirect_uri": redirect_uri,
                    "state": "abc",
                },
                follow_redirects=False,
            )
            assert r.status_code == 302
            qs = parse_qs(urlparse(r.headers["location"]).query)
            assert qs["state"] == ["abc"]
            code = qs["code"][0]

            # Wrong client_secret still rejected at /oauth/token
            r = client.post(
                "/oauth/token",
                data={
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": redirect_uri,
                    "client_id": "onlymcp",
                    "client_secret": "wrong-secret",
                },
            )
            assert r.status_code == 401
    finally:
        pm.kill_all()


def test_permissions_read_only_and_full_access_safety_latch(tmp_path: Path) -> None:
    from onlymcp.config import PermissionsConfig

    ws = tmp_path / "proj"
    ws.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("secret", encoding="utf-8")

    # 1. full_access WITHOUT safety latch falls back to workspace (blocks outside path)
    sandbox_locked = WorkspaceSandbox(
        [ws],
        permissions=PermissionsConfig(mode="full_access", allow_dangerous_full_access=False),
    )
    assert sandbox_locked.permissions.effective_mode == "workspace"
    assert not sandbox_locked.permissions.is_full_access_active
    with pytest.raises(PermissionError):
        sandbox_locked.resolve_path(str(outside))

    # 2. full_access WITH explicit safety latch allows outside path
    sandbox_full = WorkspaceSandbox(
        [ws],
        permissions=PermissionsConfig(mode="full_access", allow_dangerous_full_access=True),
    )
    assert sandbox_full.permissions.is_full_access_active
    assert sandbox_full.resolve_path(str(outside)) == outside.resolve()

    # 3. read_only blocks writes, deletes, exec, and processes
    async def run_ro() -> None:
        cfg = _make_config(
            ws,
            permissions=PermissionsConfig(mode="read_only"),
        )
        mcp, pm = create_server(cfg)
        try:
            async with Client(mcp) as client:
                r = await client.call_tool("write_file", {"path": "a.py", "content": "x=1"}, raise_on_error=False)
                assert r.is_error
                r = await client.call_tool("run_command", {"command": "echo hi"}, raise_on_error=False)
                assert r.is_error
                r = await client.call_tool("workspace_info", {})
                assert "Permission Mode: read_only" in r.content[0].text
        finally:
            pm.kill_all()

    asyncio.run(run_ro())


def test_cli_workspace_switching_and_perms_and_hot_reload(tmp_path: Path) -> None:
    import time
    from onlymcp.server import main as cli_main

    ws1 = tmp_path / "alpha"
    ws2 = tmp_path / "beta"
    ws1.mkdir()
    ws2.mkdir()
    (ws1 / "a.txt").write_text("from-alpha", encoding="utf-8")
    (ws2 / "b.txt").write_text("from-beta", encoding="utf-8")
    cfg_file = tmp_path / "config.toml"

    assert cli_main(["ws", "-c", str(cfg_file), "add", str(ws1), "--use"]) == 0
    assert cli_main(["ws", "-c", str(cfg_file), "add", str(ws2)]) == 0
    assert cli_main(["ws", "-c", str(cfg_file), "list"]) == 0

    cfg = load_config(cfg_file)
    sandbox = WorkspaceSandbox(
        cfg.workspaces,
        active_workspace=cfg.active_workspace,
        permissions=cfg.permissions,
        config_path=cfg_file,
    )
    assert sandbox.resolve_path("a.txt") == (ws1 / "a.txt").resolve()

    # Switch active workspace via CLI and verify live hot-reload
    time.sleep(0.05)
    assert cli_main(["ws", "-c", str(cfg_file), "use", "beta"]) == 0
    assert sandbox.resolve_path("b.txt") == (ws2 / "b.txt").resolve()

    # Refuses full_access without explicit dangerous flag
    assert cli_main(["perms", "-c", str(cfg_file), "set", "full_access"]) == 2
    assert cli_main(["perms", "-c", str(cfg_file), "set", "read_only"]) == 0
    sandbox.maybe_reload()
    assert sandbox.permissions.effective_mode == "read_only"
    assert not sandbox.permissions.can_write()


def test_audit_logs_trash_and_delete_cmd_guard(tmp_path: Path, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch) -> None:
    import logging
    from onlymcp.config import PermissionsConfig
    from onlymcp.sandbox import detect_delete_command
    import onlymcp.tools_fs as tools_fs

    # Command detector accuracy (no false positives on normal words)
    assert detect_delete_command("rm -rf build/") is not None
    assert detect_delete_command("del /f foo.txt") is not None
    assert detect_delete_command("Remove-Item foo.txt -Force") is not None
    assert detect_delete_command("echo hi; rm a.txt") is not None
    assert detect_delete_command("git clean -fd") is not None
    assert detect_delete_command("python -c \"import os; os.remove('a')\"") is not None
    assert detect_delete_command("echo format confirm arm card") is None
    assert detect_delete_command("git status") is None

    trashed: list[Path] = []

    def fake_trash(p: Path) -> str:
        trashed.append(p)
        p.unlink()
        return "MockRecycleBin"

    monkeypatch.setattr(tools_fs, "move_to_trash", fake_trash)

    caplog.set_level(logging.WARNING, logger="onlymcp.audit")

    async def run_ws() -> None:
        cfg = _make_config(tmp_path, permissions=PermissionsConfig(mode="workspace"))
        mcp, pm = create_server(cfg)
        try:
            async with Client(mcp) as client:
                await client.call_tool("write_file", {"path": "code.py", "content": "line1\nline2\nline3\nline4\n"})
                # Overwrite with fewer lines -> audit log
                await client.call_tool("write_file", {"path": "code.py", "content": "line1\n"})
                # edit_file deleting content -> audit log
                await client.call_tool("edit_file", {"path": "code.py", "old_text": "line1\n", "new_text": ""})
                # delete_file in workspace mode -> moves to trash
                res = await client.call_tool("delete_file", {"path": "code.py"})
                assert "Recycle Bin / Trash" in res.content[0].text
                assert len(trashed) == 1
                # delete command blocked in workspace mode
                res = await client.call_tool("run_command", {"command": "rm -f code.py"}, raise_on_error=False)
                assert res.is_error
        finally:
            pm.kill_all()

    asyncio.run(run_ws())

    joined = "\n".join(rec.getMessage() for rec in caplog.records)
    assert "[AUDIT][CONTENT_REDUCED] tool=write_file" in joined
    assert "[AUDIT][CONTENT_REDUCED] tool=edit_file" in joined
    assert "[AUDIT][DELETE] tool=delete_file action=MOVED_TO_TRASH" in joined
    assert "[AUDIT][BLOCKED_DELETE_CMD] tool=run_command" in joined

    # full_access mode still moves deleted files to Recycle Bin / Trash
    caplog.clear()

    async def run_full() -> None:
        cfg = _make_config(
            tmp_path,
            permissions=PermissionsConfig(mode="full_access", allow_dangerous_full_access=True),
        )
        mcp, pm = create_server(cfg)
        try:
            async with Client(mcp) as client:
                await client.call_tool("write_file", {"path": "perm.py", "content": "x = 1\n"})
                res = await client.call_tool("delete_file", {"path": "perm.py"})
                assert "Recycle Bin / Trash" in res.content[0].text
                assert len(trashed) == 2
        finally:
            pm.kill_all()

    asyncio.run(run_full())
    assert "[AUDIT][DELETE] tool=delete_file action=MOVED_TO_TRASH mode=full_access" in "\n".join(
        rec.getMessage() for rec in caplog.records
    )


def test_oauth_tokens_persist_across_restart(tmp_path: Path) -> None:
    from urllib.parse import parse_qs, urlparse
    from onlymcp.oauth import OAuthServer

    state_file = tmp_path / ".oauth_state.json"
    redirect_uri = "https://gemini.google.com/oauth/callback"

    # First server instance issues token
    s1 = OAuthServer(
        admin_token="admin-secret-999",
        client_id="onlymcp",
        client_secret="oauth-client-secret-888",
        state_file=state_file,
    )
    cfg1 = _make_config(tmp_path, server=ServerConfig(auth_token="admin-secret-999", path="/mcp"))
    app1, _mcp1, pm1 = create_asgi_app(cfg1, require_auth=True)
    # Use a direct config_path so create_asgi_app writes to tmp_path/.oauth_state.json
    pm1.kill_all()

    from onlymcp.auth import GatewaySecurityMiddleware
    from starlette.applications import Starlette
    from starlette.responses import JSONResponse
    from starlette.routing import Route

    dummy_app = Starlette(routes=[Route("/mcp", lambda req: JSONResponse({"ok": True}), methods=["POST"])])
    wrapped1 = GatewaySecurityMiddleware(dummy_app, auth_token="admin-secret-999", oauth=s1)
    with TestClient(wrapped1) as client:
        r = client.get(
            "/oauth/authorize",
            params={"response_type": "code", "client_id": "onlymcp", "redirect_uri": redirect_uri},
            follow_redirects=False,
        )
        assert r.status_code == 302
        code = parse_qs(urlparse(r.headers["location"]).query)["code"][0]
        r = client.post(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": redirect_uri,
                "client_id": "onlymcp",
                "client_secret": "oauth-client-secret-888",
            },
        )
        assert r.status_code == 200
        tok = r.json()["access_token"]

    assert state_file.exists()

    # Simulated restart: new OAuthServer instance loads persisted token
    s2 = OAuthServer(
        admin_token="admin-secret-999",
        client_id="onlymcp",
        client_secret="oauth-client-secret-888",
        state_file=state_file,
    )
    assert s2.validate_bearer_token(tok)


def test_first_run_auto_generates_config_and_token(tmp_path: Path) -> None:
    from onlymcp.config import ensure_default_config, is_placeholder_token

    target = tmp_path / "config.toml"
    assert not target.exists()

    created_path, token = ensure_default_config(target)
    assert created_path == target.resolve()
    assert token is not None and len(token) >= 32
    assert not is_placeholder_token(token)

    cfg = load_config(created_path)
    assert cfg.server.auth_token == token

    # Second call does not overwrite existing config
    same_path, token2 = ensure_default_config(target)
    assert same_path == created_path
    assert token2 is None


def test_split_console_command_preserves_windows_paths() -> None:
    from onlymcp.server import _split_console_command

    assert _split_console_command(r"ws add C:\Users\aqua\Desktop", posix=False) == [
        "ws",
        "add",
        r"C:\Users\aqua\Desktop",
    ]
    assert _split_console_command(
        r'ws add "C:\Users\aqua\My Folder" --use', posix=False
    ) == [
        "ws",
        "add",
        r"C:\Users\aqua\My Folder",
        "--use",
    ]
    assert _split_console_command(
        r"ws remove 'C:\Users\aqua\My Folder'", posix=False
    ) == [
        "ws",
        "remove",
        r"C:\Users\aqua\My Folder",
    ]
    assert _split_console_command(
        'ws add "/tmp/my folder" --use', posix=True
    ) == [
        "ws",
        "add",
        "/tmp/my folder",
        "--use",
    ]


def test_builtin_tool_annotations(tmp_path: Path) -> None:
    async def run() -> None:
        cfg = _make_config(tmp_path)
        mcp, pm = create_server(cfg)
        try:
            async with Client(mcp) as client:
                tools = await client.list_tools()
                by_name = {t.name: t for t in tools}
                read_only_tools = {
                    "list_dir",
                    "read_file",
                    "find_files",
                    "search_text",
                    "git_status",
                    "git_diff",
                    "git_log",
                    "workspace_info",
                    "gateway_status",
                }
                for name, tool in by_name.items():
                    ann = tool.annotations
                    assert ann is not None, f"Missing annotations for {name}"
                    assert ann.destructive_hint is False, f"{name} should set destructiveHint=False"
                    assert ann.open_world_hint is False, f"{name} should set openWorldHint=False"
                    if name in read_only_tools:
                        assert ann.read_only_hint is True, f"{name} should set readOnlyHint=True"
                    else:
                        assert ann.read_only_hint is False, f"{name} should set readOnlyHint=False"
        finally:
            pm.kill_all()

    asyncio.run(run())
