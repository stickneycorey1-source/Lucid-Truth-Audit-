"""Pure ASGI ingress body-size enforcement shared by production and simulation."""
from __future__ import annotations

import json
import re
import uuid
from typing import Any, Dict

REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")

class _PayloadTooLargeError(Exception):
    """Internal signal raised when a streaming request body exceeds MAX_BODY_BYTES."""


class StreamingBodyLimitMiddleware:
    """Pure ASGI middleware enforcing MAX_BODY_BYTES on Content-Length and chunked streams.

    - Populates scope["state"]["request_id"] for downstream routes & dependencies.
    - Injects X-Request-ID and security headers on all HTTP responses.
    - Fast-fails oversized Content-Length headers.
    - Counts raw bytes on the ASGI receive stream for Transfer-Encoding: chunked.
    - Aborts immediately with HTTP 413 the moment the limit is crossed.
    - Never materializes an oversized body in memory.
    - Emits the same structured detail format used by the rest of the gateway.
    """

    def __init__(self, app: Any, max_body_bytes: int = 256 * 1024) -> None:
        self.app = app
        self.max_body_bytes = max(1, int(max_body_bytes))

    async def __call__(self, scope: Dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        # Extract request ID for consistent state & security headers
        req_id = str(uuid.uuid4())
        for raw_name, raw_val in scope.get("headers") or ():
            if raw_name.lower() == b"x-request-id":
                try:
                    candidate = raw_val.decode("latin-1").strip()
                    if REQUEST_ID_RE.match(candidate):
                        req_id = candidate
                except Exception:
                    pass
                break

        # 0. Populate request.state.request_id for downstream routes & dependencies
        scope.setdefault("state", {})["request_id"] = req_id

        # 1. Fast-path check on Content-Length
        for raw_name, raw_val in scope.get("headers") or ():
            if raw_name.lower() == b"content-length":
                try:
                    if int(raw_val.decode("ascii").strip()) > self.max_body_bytes:
                        await self._send_413(send, req_id)
                        return
                except (ValueError, UnicodeDecodeError):
                    pass
                break

        # 2. Streaming byte counter
        received_bytes = 0
        response_started = False
        limit_exceeded = False

        async def limited_receive() -> Dict[str, Any]:
            nonlocal received_bytes, limit_exceeded
            message = await receive()
            if message.get("type") == "http.request":
                body = message.get("body", b"")
                received_bytes += len(body)
                if received_bytes > self.max_body_bytes:
                    limit_exceeded = True
                    raise _PayloadTooLargeError()
            return message

        async def tracked_send(message: Dict[str, Any]) -> None:
            nonlocal response_started
            if limit_exceeded:
                if not response_started:
                    response_started = True
                    await self._send_413(send, req_id)
                return
            if message.get("type") == "http.response.start":
                response_started = True
                headers = list(message.get("headers") or ())
                existing = {k.lower() for k, _ in headers}
                for key, val in (
                    (b"x-request-id", req_id.encode("latin-1")),
                    (b"cache-control", b"no-store"),
                    (b"x-content-type-options", b"nosniff"),
                    (b"x-frame-options", b"DENY"),
                ):
                    if key not in existing:
                        headers.append((key, val))
                message = {**message, "headers": headers}
            await send(message)

        try:
            await self.app(scope, limited_receive, tracked_send)
        except _PayloadTooLargeError:
            if not response_started:
                response_started = True
                await self._send_413(send, req_id)

    async def _send_413(self, send: Any, req_id: str) -> None:
        payload = json.dumps(
            {
                "detail": {
                    "vector": "ingress.body_too_large",
                    "message": "Request body exceeds maximum allowed size",
                }
            },
            separators=(",", ":"),
        ).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": 413,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(payload)).encode("ascii")),
                    (b"x-request-id", req_id.encode("latin-1")),
                    (b"cache-control", b"no-store"),
                    (b"x-content-type-options", b"nosniff"),
                    (b"x-frame-options", b"DENY"),
                ],
            }
        )
        await send({"type": "http.response.body", "body": payload, "more_body": False})


