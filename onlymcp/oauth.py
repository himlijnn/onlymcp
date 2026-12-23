from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import os
import secrets
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

MAX_OAUTH_BODY_BYTES = 64 * 1024  # 64 KB cap for OAuth form/JSON bodies
MAX_DYNAMIC_CLIENTS = 32

Scope = dict[str, Any]
Receive = Any
Send = Any


def _b64url_sha256(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _append_query(url: str, params: dict[str, str]) -> str:
    parsed = urlparse(url)
    query = parse_qs(parsed.query, keep_blank_values=True)
    for k, v in params.items():
        query[k] = [v]
    new_query = urlencode(query, doseq=True)
    return urlunparse(parsed._replace(query=new_query))


def _is_valid_redirect_uri(uri: str) -> bool:
    if not uri:
        return False
    parsed = urlparse(uri)
    if parsed.scheme == "https" and parsed.netloc:
        return True
    if parsed.scheme == "http" and parsed.hostname in ("127.0.0.1", "localhost", "::1"):
        return True
    return False


class PayloadTooLargeError(ValueError):
    pass


async def _read_body(receive: Receive, max_bytes: int = MAX_OAUTH_BODY_BYTES) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        message = await receive()
        if message["type"] == "http.request":
            body = message.get("body", b"")
            if body:
                total += len(body)
                if total > max_bytes:
                    raise PayloadTooLargeError(f"Request body exceeds limit of {max_bytes} bytes.")
                chunks.append(body)
            if not message.get("more_body", False):
                break
        elif message["type"] == "http.disconnect":
            break
    return b"".join(chunks)


async def send_json(
    send: Send,
    status: int,
    payload: dict[str, Any],
    extra_headers: list[tuple[bytes, bytes]] | None = None,
) -> None:
    body = json.dumps(payload).encode("utf-8")
    headers = [
        (b"content-type", b"application/json"),
        (b"content-length", str(len(body)).encode("ascii")),
        (b"cache-control", b"no-store"),
    ]
    if extra_headers:
        headers.extend(extra_headers)
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": body})


async def send_html(
    send: Send,
    status: int,
    content: str,
    extra_headers: list[tuple[bytes, bytes]] | None = None,
) -> None:
    body = content.encode("utf-8")
    headers = [
        (b"content-type", b"text/html; charset=utf-8"),
        (b"content-length", str(len(body)).encode("ascii")),
        (b"cache-control", b"no-store"),
    ]
    if extra_headers:
        headers.extend(extra_headers)
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": body})


async def send_redirect(
    send: Send,
    location: str,
    extra_headers: list[tuple[bytes, bytes]] | None = None,
) -> None:
    headers = [
        (b"location", location.encode("latin-1")),
        (b"cache-control", b"no-store"),
    ]
    if extra_headers:
        headers.extend(extra_headers)
    await send({"type": "http.response.start", "status": 302, "headers": headers})
    await send({"type": "http.response.body", "body": b""})


@dataclass
class RegisteredClient:
    client_id: str
    client_secret: str | None
    redirect_uris: list[str] = field(default_factory=list)
    client_name: str = "MCP Client"
    is_static: bool = False


@dataclass
class AuthCode:
    code: str
    client_id: str
    redirect_uri: str
    code_challenge: str
    code_challenge_method: str
    scope: str
    expires_at: float


@dataclass
class IssuedToken:
    token: str
    client_id: str
    scope: str
    expires_at: float
    kind: str  # "access" | "refresh"


class OAuthServer:
    """Minimal RFC 9728 / RFC 8414 / OAuth 2.1 + PKCE Authorization Server for MCP web clients (e.g. Gemini)."""

    def __init__(
        self,
        *,
        admin_token: str,
        mcp_path: str = "/mcp",
        client_id: str = "onlymcp",
        client_secret: str | None = None,
        access_token_ttl: int = 86400,
        refresh_token_ttl: int = 30 * 86400,
        public_url: str = "",
        require_token_on_authorize: bool = False,
        allow_dcr: bool = False,
        state_file: Path | None = None,
    ) -> None:
        self.admin_token = admin_token.strip()
        self.mcp_path = mcp_path if mcp_path.startswith("/") else "/" + mcp_path
        self.access_token_ttl = max(60, int(access_token_ttl))
        self.refresh_token_ttl = max(300, int(refresh_token_ttl))
        self.public_url = public_url.strip().rstrip("/")
        self.require_token_on_authorize = require_token_on_authorize
        self.allow_dcr = allow_dcr
        self.state_file = state_file.resolve() if state_file else None

        self.static_client_id = client_id.strip() or "onlymcp"
        # Default static client_secret to admin_token if not explicitly separated
        self.static_client_secret = (client_secret if client_secret is not None else self.admin_token).strip()

        self._clients: dict[str, RegisteredClient] = {}
        self._codes: dict[str, AuthCode] = {}
        self._access_tokens: dict[str, IssuedToken] = {}
        self._refresh_tokens: dict[str, IssuedToken] = {}

        if self.static_client_id:
            self._clients[self.static_client_id] = RegisteredClient(
                client_id=self.static_client_id,
                client_secret=self.static_client_secret or None,
                redirect_uris=[],  # Allow any valid HTTPS/localhost redirect URI for static client
                client_name="onlymcp Static Client",
                is_static=True,
            )

        self._load_state()

    def _load_state(self) -> None:
        """Restore previously registered dynamic clients and issued tokens so restarts don't force re-auth."""
        if not self.state_file or not self.state_file.exists():
            return
        try:
            data = json.loads(self.state_file.read_text(encoding="utf-8"))
        except Exception:
            return
        now = time.time()
        for cid, c in (data.get("clients") or {}).items():
            if cid == self.static_client_id:
                continue
            self._clients[cid] = RegisteredClient(
                client_id=str(c.get("client_id", cid)),
                client_secret=c.get("client_secret"),
                redirect_uris=[str(u) for u in (c.get("redirect_uris") or [])],
                client_name=str(c.get("client_name", "MCP Client")),
                is_static=False,
            )
        for tok, rec in (data.get("access_tokens") or {}).items():
            exp = float(rec.get("expires_at", 0))
            if exp > now:
                self._access_tokens[tok] = IssuedToken(
                    token=tok,
                    client_id=str(rec.get("client_id", "")),
                    scope=str(rec.get("scope", "mcp")),
                    expires_at=exp,
                    kind="access",
                )
        for tok, rec in (data.get("refresh_tokens") or {}).items():
            exp = float(rec.get("expires_at", 0))
            if exp > now:
                self._refresh_tokens[tok] = IssuedToken(
                    token=tok,
                    client_id=str(rec.get("client_id", "")),
                    scope=str(rec.get("scope", "mcp")),
                    expires_at=exp,
                    kind="refresh",
                )

    def _save_state(self) -> None:
        """Persist OAuth clients and active tokens to disk (if state_file is configured)."""
        if not self.state_file:
            return
        self._cleanup()
        payload = {
            "clients": {
                cid: {
                    "client_id": c.client_id,
                    "client_secret": c.client_secret,
                    "redirect_uris": c.redirect_uris,
                    "client_name": c.client_name,
                }
                for cid, c in self._clients.items()
                if not c.is_static
            },
            "access_tokens": {
                tok: {
                    "client_id": r.client_id,
                    "scope": r.scope,
                    "expires_at": r.expires_at,
                }
                for tok, r in self._access_tokens.items()
            },
            "refresh_tokens": {
                tok: {
                    "client_id": r.client_id,
                    "scope": r.scope,
                    "expires_at": r.expires_at,
                }
                for tok, r in self._refresh_tokens.items()
            },
        }
        try:
            tmp_path = self.state_file.with_name(self.state_file.name + ".tmp")
            tmp_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
            if os.name != "nt":
                try:
                    os.chmod(tmp_path, 0o600)
                except OSError:
                    pass
            os.replace(tmp_path, self.state_file)
        except OSError:
            pass

    def _cleanup(self) -> None:
        now = time.time()
        self._codes = {k: v for k, v in self._codes.items() if v.expires_at > now}
        self._access_tokens = {k: v for k, v in self._access_tokens.items() if v.expires_at > now}
        self._refresh_tokens = {k: v for k, v in self._refresh_tokens.items() if v.expires_at > now}

    def get_public_base(self, scope: Scope, headers_lookup: Any) -> str:
        if self.public_url:
            return self.public_url
        host = headers_lookup(scope, b"x-forwarded-host") or headers_lookup(scope, b"host") or "127.0.0.1:7739"
        host = host.split(",")[0].strip()
        proto = headers_lookup(scope, b"x-forwarded-proto")
        if proto:
            proto = proto.split(",")[0].strip().lower()
        else:
            if "ngrok" in host.lower():
                proto = "https"
            else:
                proto = scope.get("scheme") or "http"
        return f"{proto}://{host}".rstrip("/")

    def resource_metadata_url(self, base_url: str) -> str:
        return f"{base_url}/.well-known/oauth-protected-resource"

    def validate_bearer_token(self, token: str) -> bool:
        if not token:
            return False
        # Still allow the static admin/auth token directly for CLI/local clients
        if self.admin_token and hmac.compare_digest(token, self.admin_token):
            return True
        self._cleanup()
        rec = self._access_tokens.get(token)
        return rec is not None and rec.expires_at > time.time()

    def _extract_client_credentials(
        self,
        scope: Scope,
        headers_lookup: Any,
        form: dict[str, list[str]],
    ) -> tuple[str, str]:
        auth_header = headers_lookup(scope, b"authorization") or ""
        if auth_header.lower().startswith("basic "):
            try:
                raw = base64.b64decode(auth_header[6:].strip()).decode("utf-8")
                if ":" in raw:
                    cid, csec = raw.split(":", 1)
                    return cid, csec
            except Exception:
                pass
        cid = (form.get("client_id") or [""])[0]
        csec = (form.get("client_secret") or [""])[0]
        return cid, csec

    def _verify_client(self, client_id: str, client_secret: str) -> RegisteredClient | None:
        client = self._clients.get(client_id)
        if not client:
            return None
        if client.client_secret:
            if not client_secret or not hmac.compare_digest(client_secret, client.client_secret):
                return None
        return client

    def _needs_password_on_authorize(self, client: RegisteredClient) -> bool:
        """Require admin token on the HTML form unless using the pre-shared static client with a secret."""
        if self.require_token_on_authorize:
            return True
        # Static client is already protected by client_secret at POST /oauth/token.
        return not (client.is_static and bool(client.client_secret))

    def _render_authorize_page(
        self,
        *,
        client_id: str,
        redirect_uri: str,
        state: str,
        code_challenge: str,
        code_challenge_method: str,
        scope_str: str,
        require_password: bool = True,
        error: str = "",
    ) -> str:
        err_block = (
            f'<div class="err">{html.escape(error)}</div>' if error else ""
        )
        password_block = (
            '<label for="token">Enter your <code>server.auth_token</code> to approve:</label>'
            '<input id="token" name="token" type="password" required autofocus placeholder="Your auth_token" />'
            if require_password
            else '<p class="hint">Your client secret will be verified automatically during token exchange.</p>'
        )
        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Authorize onlymcp</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #e2e8f0; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; }}
  .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 28px; width: 100%; max-width: 420px; box-shadow: 0 20px 40px rgba(0,0,0,0.4); }}
  h1 {{ margin: 0 0 8px; font-size: 20px; }}
  p {{ margin: 0 0 16px; color: #94a3b8; font-size: 14px; line-height: 1.5; }}
  .hint {{ font-size: 13px; color: #93c5fd; margin-bottom: 16px; }}
  .meta {{ background: #0f172a; border-radius: 8px; padding: 12px; font-size: 12px; color: #cbd5e1; margin-bottom: 16px; word-break: break-all; }}
  label {{ display: block; font-size: 13px; margin-bottom: 6px; color: #cbd5e1; }}
  input[type=password] {{ width: 100%; box-sizing: border-box; padding: 10px 12px; border-radius: 8px; border: 1px solid #475569; background: #0f172a; color: #f8fafc; font-size: 14px; margin-bottom: 16px; }}
  button {{ width: 100%; padding: 10px 14px; border-radius: 8px; border: none; background: #3b82f6; color: white; font-size: 14px; font-weight: 600; cursor: pointer; }}
  button:hover {{ background: #2563eb; }}
  .err {{ background: #7f1d1d; color: #fecaca; padding: 10px 12px; border-radius: 8px; font-size: 13px; margin-bottom: 14px; }}
</style>
</head>
<body>
  <div class="card">
    <h1>Authorize onlymcp Access</h1>
    <p>An external MCP client is requesting access to your local workspace, command execution, and mounted MCP tools.</p>
    <div class="meta">
      <div><strong>Client ID:</strong> {html.escape(client_id)}</div>
      <div><strong>Redirect URI:</strong> {html.escape(redirect_uri)}</div>
      <div><strong>Scope:</strong> {html.escape(scope_str or "mcp")}</div>
    </div>
    {err_block}
    <form method="POST" action="/oauth/authorize">
      <input type="hidden" name="client_id" value="{html.escape(client_id)}" />
      <input type="hidden" name="redirect_uri" value="{html.escape(redirect_uri)}" />
      <input type="hidden" name="state" value="{html.escape(state)}" />
      <input type="hidden" name="code_challenge" value="{html.escape(code_challenge)}" />
      <input type="hidden" name="code_challenge_method" value="{html.escape(code_challenge_method)}" />
      <input type="hidden" name="scope" value="{html.escape(scope_str)}" />
      {password_block}
      <button type="submit">Approve &amp; Connect</button>
    </form>
  </div>
</body>
</html>"""

    async def handle_request(
        self,
        scope: Scope,
        receive: Receive,
        send: Send,
        headers_lookup: Any,
        cors_headers: list[tuple[bytes, bytes]],
    ) -> bool:
        """Handle OAuth / well-known routes. Returns True if handled, False otherwise."""
        path = scope.get("path", "")
        method = scope.get("method", "GET").upper()
        base_url = self.get_public_base(scope, headers_lookup)

        # RFC 9728 Protected Resource Metadata
        if method == "GET" and path in (
            "/.well-known/oauth-protected-resource",
            f"/.well-known/oauth-protected-resource{self.mcp_path}",
        ):
            await send_json(
                send,
                200,
                {
                    "resource": f"{base_url}{self.mcp_path}",
                    "authorization_servers": [base_url],
                    "bearer_methods_supported": ["header"],
                    "scopes_supported": ["mcp"],
                },
                cors_headers,
            )
            return True

        # RFC 8414 Authorization Server Metadata (and OpenID discovery alias)
        if method == "GET" and path in (
            "/.well-known/oauth-authorization-server",
            "/.well-known/openid-configuration",
        ):
            meta: dict[str, Any] = {
                "issuer": base_url,
                "authorization_endpoint": f"{base_url}/oauth/authorize",
                "token_endpoint": f"{base_url}/oauth/token",
                "response_types_supported": ["code"],
                "grant_types_supported": ["authorization_code", "refresh_token"],
                "code_challenge_methods_supported": ["S256"],
                "token_endpoint_auth_methods_supported": [
                    "client_secret_post",
                    "client_secret_basic",
                    "none",
                ],
                "scopes_supported": ["mcp"],
            }
            if self.allow_dcr:
                meta["registration_endpoint"] = f"{base_url}/oauth/register"
            await send_json(send, 200, meta, cors_headers)
            return True

        # RFC 7591 Dynamic Client Registration (disabled by default to prevent public DoS)
        if method == "POST" and path == "/oauth/register":
            if not self.allow_dcr:
                await send_json(
                    send,
                    403,
                    {"error": "access_denied", "error_description": "Dynamic client registration is disabled."},
                    cors_headers,
                )
                return True
            dynamic_count = sum(1 for c in self._clients.values() if not c.is_static)
            if dynamic_count >= MAX_DYNAMIC_CLIENTS:
                await send_json(
                    send,
                    429,
                    {"error": "too_many_clients", "error_description": "Dynamic client registration limit reached."},
                    cors_headers,
                )
                return True
            try:
                raw = await _read_body(receive)
            except PayloadTooLargeError as exc:
                await send_json(send, 413, {"error": "invalid_request", "error_description": str(exc)}, cors_headers)
                return True
            try:
                data = json.loads(raw.decode("utf-8")) if raw else {}
            except Exception:
                await send_json(send, 400, {"error": "invalid_client_metadata"}, cors_headers)
                return True

            redirect_uris = [str(u) for u in (data.get("redirect_uris") or [])]
            if not redirect_uris or not all(_is_valid_redirect_uri(u) for u in redirect_uris):
                await send_json(
                    send,
                    400,
                    {"error": "invalid_redirect_uri", "error_description": "Valid HTTPS or localhost redirect_uri required."},
                    cors_headers,
                )
                return True

            cid = f"dyn_{secrets.token_urlsafe(12)}"
            auth_method = str(data.get("token_endpoint_auth_method", "client_secret_post"))
            csec = None if auth_method == "none" else secrets.token_urlsafe(24)
            client_name = str(data.get("client_name", "MCP Client"))

            self._clients[cid] = RegisteredClient(
                client_id=cid,
                client_secret=csec,
                redirect_uris=redirect_uris,
                client_name=client_name,
                is_static=False,
            )
            self._save_state()
            resp: dict[str, Any] = {
                "client_id": cid,
                "client_id_issued_at": int(time.time()),
                "client_name": client_name,
                "redirect_uris": redirect_uris,
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
                "token_endpoint_auth_method": auth_method,
            }
            if csec is not None:
                resp["client_secret"] = csec
                resp["client_secret_expires_at"] = 0
            await send_json(send, 201, resp, cors_headers)
            return True

        # Authorization Endpoint (GET -> HTML form)
        if method == "GET" and path == "/oauth/authorize":
            qs = parse_qs(scope.get("query_string", b"").decode("latin-1"), keep_blank_values=True)
            client_id = (qs.get("client_id") or [""])[0]
            redirect_uri = (qs.get("redirect_uri") or [""])[0]
            response_type = (qs.get("response_type") or ["code"])[0]
            state = (qs.get("state") or [""])[0]
            code_challenge = (qs.get("code_challenge") or [""])[0]
            code_challenge_method = (qs.get("code_challenge_method") or ["S256"])[0]
            scope_str = (qs.get("scope") or ["mcp"])[0]

            if response_type != "code":
                await send_json(send, 400, {"error": "unsupported_response_type"}, cors_headers)
                return True
            client = self._clients.get(client_id)
            if not client:
                await send_json(
                    send,
                    400,
                    {"error": "invalid_client", "error_description": f"Unknown client_id '{client_id}'."},
                    cors_headers,
                )
                return True
            if not _is_valid_redirect_uri(redirect_uri):
                await send_json(send, 400, {"error": "invalid_redirect_uri"}, cors_headers)
                return True
            if not client.is_static and redirect_uri not in client.redirect_uris:
                await send_json(send, 400, {"error": "invalid_redirect_uri"}, cors_headers)
                return True

            require_pw = self._needs_password_on_authorize(client)
            if not require_pw:
                self._cleanup()
                code = secrets.token_urlsafe(32)
                self._codes[code] = AuthCode(
                    code=code,
                    client_id=client_id,
                    redirect_uri=redirect_uri,
                    code_challenge=code_challenge,
                    code_challenge_method=code_challenge_method,
                    scope=scope_str or "mcp",
                    expires_at=time.time() + 180,
                )
                params = {"code": code}
                if state:
                    params["state"] = state
                await send_redirect(send, _append_query(redirect_uri, params), cors_headers)
                return True

            page = self._render_authorize_page(
                client_id=client_id,
                redirect_uri=redirect_uri,
                state=state,
                code_challenge=code_challenge,
                code_challenge_method=code_challenge_method,
                scope_str=scope_str,
                require_password=require_pw,
            )
            await send_html(send, 200, page, cors_headers)
            return True

        # Authorization Endpoint (POST -> Verify admin token & issue auth code)
        if method == "POST" and path == "/oauth/authorize":
            try:
                raw = await _read_body(receive)
            except PayloadTooLargeError as exc:
                await send_json(send, 413, {"error": "invalid_request", "error_description": str(exc)}, cors_headers)
                return True
            form = parse_qs(raw.decode("utf-8"), keep_blank_values=True)
            client_id = (form.get("client_id") or [""])[0]
            redirect_uri = (form.get("redirect_uri") or [""])[0]
            state = (form.get("state") or [""])[0]
            code_challenge = (form.get("code_challenge") or [""])[0]
            code_challenge_method = (form.get("code_challenge_method") or ["S256"])[0]
            scope_str = (form.get("scope") or ["mcp"])[0]
            entered_token = (form.get("token") or [""])[0].strip()

            client = self._clients.get(client_id)
            if not client or not _is_valid_redirect_uri(redirect_uri):
                await send_json(send, 400, {"error": "invalid_request"}, cors_headers)
                return True
            if not client.is_static and redirect_uri not in client.redirect_uris:
                await send_json(send, 400, {"error": "invalid_redirect_uri"}, cors_headers)
                return True

            require_pw = self._needs_password_on_authorize(client)
            if require_pw and (not entered_token or not hmac.compare_digest(entered_token, self.admin_token)):
                page = self._render_authorize_page(
                    client_id=client_id,
                    redirect_uri=redirect_uri,
                    state=state,
                    code_challenge=code_challenge,
                    code_challenge_method=code_challenge_method,
                    scope_str=scope_str,
                    require_password=True,
                    error="Invalid auth_token. Please check server.auth_token in config.toml.",
                )
                await send_html(send, 403, page, cors_headers)
                return True

            self._cleanup()
            code = secrets.token_urlsafe(32)
            self._codes[code] = AuthCode(
                code=code,
                client_id=client_id,
                redirect_uri=redirect_uri,
                code_challenge=code_challenge,
                code_challenge_method=code_challenge_method,
                scope=scope_str or "mcp",
                expires_at=time.time() + 180,
            )
            params = {"code": code}
            if state:
                params["state"] = state
            await send_redirect(send, _append_query(redirect_uri, params), cors_headers)
            return True

        # Token Endpoint
        if method == "POST" and path == "/oauth/token":
            self._cleanup()
            try:
                raw = await _read_body(receive)
            except PayloadTooLargeError as exc:
                await send_json(send, 413, {"error": "invalid_request", "error_description": str(exc)}, cors_headers)
                return True
            content_type = (headers_lookup(scope, b"content-type") or "").lower()
            if "application/json" in content_type:
                try:
                    data = json.loads(raw.decode("utf-8"))
                    form = {str(k): [str(v)] for k, v in data.items()}
                except Exception:
                    await send_json(send, 400, {"error": "invalid_request"}, cors_headers)
                    return True
            else:
                form = parse_qs(raw.decode("utf-8"), keep_blank_values=True)

            grant_type = (form.get("grant_type") or [""])[0]
            client_id, client_secret = self._extract_client_credentials(scope, headers_lookup, form)
            client = self._verify_client(client_id, client_secret)
            if not client:
                await send_json(send, 401, {"error": "invalid_client"}, cors_headers)
                return True

            if grant_type == "authorization_code":
                code_val = (form.get("code") or [""])[0]
                redirect_uri = (form.get("redirect_uri") or [""])[0]
                code_verifier = (form.get("code_verifier") or [""])[0]

                auth_code = self._codes.pop(code_val, None)
                if not auth_code or auth_code.expires_at <= time.time():
                    await send_json(send, 400, {"error": "invalid_grant", "error_description": "Invalid or expired code."}, cors_headers)
                    return True
                if auth_code.client_id != client_id:
                    await send_json(send, 400, {"error": "invalid_grant", "error_description": "Client mismatch."}, cors_headers)
                    return True
                if redirect_uri and auth_code.redirect_uri != redirect_uri:
                    await send_json(send, 400, {"error": "invalid_grant", "error_description": "Redirect URI mismatch."}, cors_headers)
                    return True
                if auth_code.code_challenge:
                    if not code_verifier:
                        await send_json(send, 400, {"error": "invalid_grant", "error_description": "Missing code_verifier."}, cors_headers)
                        return True
                    if auth_code.code_challenge_method.upper() != "S256":
                        await send_json(send, 400, {"error": "invalid_grant", "error_description": "Only S256 PKCE is supported."}, cors_headers)
                        return True
                    expected = _b64url_sha256(code_verifier)
                    if not hmac.compare_digest(expected, auth_code.code_challenge):
                        await send_json(send, 400, {"error": "invalid_grant", "error_description": "PKCE verification failed."}, cors_headers)
                        return True

                scope_str = auth_code.scope
            elif grant_type == "refresh_token":
                rt_val = (form.get("refresh_token") or [""])[0]
                rt_rec = self._refresh_tokens.pop(rt_val, None)
                if not rt_rec or rt_rec.expires_at <= time.time() or rt_rec.client_id != client_id:
                    await send_json(send, 400, {"error": "invalid_grant", "error_description": "Invalid or expired refresh_token."}, cors_headers)
                    return True
                scope_str = rt_rec.scope
            else:
                await send_json(send, 400, {"error": "unsupported_grant_type"}, cors_headers)
                return True

            now = time.time()
            access_token = secrets.token_urlsafe(32)
            refresh_token = secrets.token_urlsafe(32)
            self._access_tokens[access_token] = IssuedToken(
                token=access_token,
                client_id=client_id,
                scope=scope_str,
                expires_at=now + self.access_token_ttl,
                kind="access",
            )
            self._refresh_tokens[refresh_token] = IssuedToken(
                token=refresh_token,
                client_id=client_id,
                scope=scope_str,
                expires_at=now + self.refresh_token_ttl,
                kind="refresh",
            )
            self._save_state()
            await send_json(
                send,
                200,
                {
                    "access_token": access_token,
                    "token_type": "Bearer",
                    "expires_in": self.access_token_ttl,
                    "refresh_token": refresh_token,
                    "scope": scope_str,
                },
                cors_headers,
            )
            return True

        return False
