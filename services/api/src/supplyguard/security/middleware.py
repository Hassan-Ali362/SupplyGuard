"""ASGI middleware: CSRF origin checks, request body caps, and security headers."""

import json
from urllib.parse import urlsplit

from starlette.types import ASGIApp, Message, Receive, Scope, Send

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def _origin_of(url: str) -> str | None:
    parts = urlsplit(url)
    if not parts.scheme or not parts.netloc:
        return None
    return f"{parts.scheme}://{parts.netloc}"


async def _reject(send: Send, status: int, code: str, detail: str) -> None:
    body = json.dumps({"error": {"code": code, "message": detail}}).encode()
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode()),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body})


class OriginCheckMiddleware:
    """Cookie-authenticated, state-changing requests must come from an allowed origin.

    Combined with SameSite=Lax session cookies this blocks cross-site request forgery.
    Requests without the session cookie (e.g. future token-authenticated CLI clients)
    carry no ambient credentials and are not subject to the check.
    """

    def __init__(self, app: ASGIApp, allowed_origins: list[str], cookie_name: str) -> None:
        self.app = app
        self.allowed = {o.rstrip("/") for o in allowed_origins}
        self.cookie_name = cookie_name.encode()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["method"] in SAFE_METHODS:
            await self.app(scope, receive, send)
            return
        headers = dict(scope["headers"])
        if self.cookie_name + b"=" in headers.get(b"cookie", b""):
            origin = headers.get(b"origin", b"").decode() or None
            if origin is None and (referer := headers.get(b"referer")):
                origin = _origin_of(referer.decode())
            if origin not in self.allowed:
                await _reject(send, 403, "forbidden_origin", "Cross-origin request rejected")
                return
        await self.app(scope, receive, send)


class BodySizeLimitMiddleware:
    """Abort requests whose body exceeds a cap, before it is spooled to disk.

    Counts bytes as they arrive, so it also covers chunked uploads without
    Content-Length. The body is read before the caller is identified, so the large limits
    for uploads apply only to requests that carry credentials at all.
    """

    def __init__(
        self,
        app: ASGIApp,
        default_limit: int,
        upload_limit: int,
        image_limit: int,
        cookie_name: str,
    ) -> None:
        self.app = app
        self.default_limit = default_limit
        self.upload_limit = upload_limit
        self.image_limit = image_limit
        self.cookie = cookie_name.encode() + b"="

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = dict(scope["headers"])
        known = self.cookie in headers.get(b"cookie", b"") or b"authorization" in headers
        limit = self.default_limit
        if not known:
            pass
        elif scope["path"].endswith("/image/upload"):
            limit = self.image_limit
        elif scope["path"].endswith("/upload"):
            limit = self.upload_limit
        declared = headers.get(b"content-length")
        if declared is not None and declared.isdigit() and int(declared) > limit:
            await _reject(send, 413, "payload_too_large", "Request body too large")
            return

        received = 0
        response_started = False

        async def limited_receive() -> Message:
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > limit:
                    raise _BodyTooLarge
            return message

        async def tracking_send(message: Message) -> None:
            nonlocal response_started
            if message["type"] == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, limited_receive, tracking_send)
        except _BodyTooLarge:
            if not response_started:
                await _reject(send, 413, "payload_too_large", "Request body too large")


class _BodyTooLarge(Exception):
    pass


class SecurityHeadersMiddleware:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", []))
                headers += [
                    (b"x-content-type-options", b"nosniff"),
                    (b"x-frame-options", b"DENY"),
                    (b"referrer-policy", b"strict-origin-when-cross-origin"),
                    (b"cache-control", b"no-store"),
                ]
                message["headers"] = headers
            await send(message)

        await self.app(scope, receive, send_with_headers)
