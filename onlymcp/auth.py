from __future__ import annotations

import hmac
import logging
from typing import Any, Callable, Iterable

from .oauth import OAuthServer, send_json

logger = logging.getLogger("onlymcp.auth")

Scope = dict[str, Any]
Receive = Callable[[], Any]
Send = Callable[[dict[str, Any]], Any]
ASGIApp = Callable[[Scope, Receive, Send], Any]


class GatewaySecurityMiddleware:
    """ASGI middleware providing OAuth 2.1 + Bearer token auth, CORS, and SSE no-buffering headers."""

    def __init__(
        self,
        app: ASGIApp,
        auth_token: str | None,
        oauth: OAuthServer | None = None,
        cors_origins: Iterable[str] = ("*",),
        public_paths: Iterable[str] = ("/healthz",),
    ) -> None:
        self.app = app
        self.auth_token = auth_token.strip() if auth_token else ""
        self.oauth = oauth
        self.cors_origins = list(cors_origins) or ["*"]
        self.public_paths = set(public_paths)

    def _cors_headers(self, request_origin: str | None) -> list[tuple[bytes, bytes]]:
        if "*" in self.cors_origins:
            allow_origin = request_origin or "*"
        elif request_origin and request_origin in self.cors_origins:
            allow_origin = request_origin
        else:
            allow_origin = self.cors_origins[0]

        return [
            (b"access-control-allow-origin", allow_origin.encode("latin-1")),
            (b"access-control-allow-methods", b"GET, POST, DELETE, OPTIONS"),
            (b"access-control-allow-headers", b"Authorization, Content-Type, Accept, Mcp-Session-Id, Last-Event-ID"),
            (b"access-control-expose-headers", b"Mcp-Session-Id"),
        ]

    def _extract_header(self, scope: Scope, name: bytes) -> str | None:
        for k, v in scope.get("headers") or []:
            if k.lower() == name:
                return v.decode("latin-1")
        return None

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        method = scope.get("method", "GET").upper()
        origin = self._extract_header(scope, b"origin")
        cors_headers = self._cors_headers(origin)

        # Preflight CORS
        if method == "OPTIONS":
            await send({"type": "http.response.start", "status": 204, "headers": cors_headers})
            await send({"type": "http.response.body", "body": b""})
            return

        # Built-in unauthenticated health check
        if path == "/healthz" and method == "GET":
            await send_json(send, 200, {"status": "ok"}, cors_headers)
            return

        # OAuth 2.1 discovery, DCR, authorize, and token endpoints
        if self.oauth is not None:
            handled = await self.oauth.handle_request(
                scope,
                receive,
                send,
                self._extract_header,
                cors_headers,
            )
            if handled:
                return

        # Bearer authentication (supports both OAuth access tokens and static auth_token)
        if (self.auth_token or self.oauth is not None) and path not in self.public_paths:
            auth_header = self._extract_header(scope, b"authorization") or ""
            provided = ""
            if auth_header.lower().startswith("bearer "):
                provided = auth_header[7:].strip()

            authorized = False
            if self.oauth is not None:
                authorized = self.oauth.validate_bearer_token(provided)
            elif self.auth_token:
                authorized = bool(provided and hmac.compare_digest(provided, self.auth_token))

            if not authorized:
                reason = "missing Authorization Bearer header" if not provided else "unknown or expired token"
                logger.warning("Rejected %s %s -> 401 (%s)", method, path, reason)
                if self.oauth is not None:
                    base_url = self.oauth.get_public_base(scope, self._extract_header)
                    meta_url = self.oauth.resource_metadata_url(base_url)
                    www_auth = f'Bearer realm="onlymcp", resource_metadata="{meta_url}"'.encode("latin-1")
                else:
                    www_auth = b'Bearer realm="onlymcp"'
                await send_json(
                    send,
                    401,
                    {"error": "Unauthorized", "detail": "Missing or invalid Bearer token."},
                    cors_headers + [(b"www-authenticate", www_auth)],
                )
                return

        async def send_with_headers(message: dict[str, Any]) -> None:
            if message["type"] == "http.response.start":
                headers = list(message.get("headers") or [])
                existing_keys = {k.lower() for k, _ in headers}

                for k, v in cors_headers:
                    if k.lower() not in existing_keys:
                        headers.append((k, v))

                # Disable proxy buffering for SSE streams (important for ngrok)
                content_type = ""
                for k, v in headers:
                    if k.lower() == b"content-type":
                        content_type = v.decode("latin-1").lower()
                        break
                if "text/event-stream" in content_type and b"x-accel-buffering" not in existing_keys:
                    headers.append((b"x-accel-buffering", b"no"))

                message["headers"] = headers
            await send(message)

        await self.app(scope, receive, send_with_headers)
