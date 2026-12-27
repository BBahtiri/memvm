"""Pure-Python stdlib asyncio ASGI 3.0 test client (zero external HTTP client dependency)."""

from __future__ import annotations

import asyncio
import json as json_mod
from collections.abc import Mapping
from contextlib import suppress
from dataclasses import dataclass
from typing import Any, Self
from urllib.parse import unquote, urlencode, urlsplit


class CaseInsensitiveHeaders(dict[str, str]):
    """Dictionary with lowercase-normalized header lookup preserving dict compatibility."""

    def __init__(self, pairs: list[tuple[str, str]] | Mapping[str, str] | None = None) -> None:
        super().__init__()
        if pairs is None:
            return
        items = pairs.items() if isinstance(pairs, Mapping) else pairs
        for key, value in items:
            self[str(key).lower()] = str(value)

    def __getitem__(self, key: str) -> str:
        return super().__getitem__(key.lower())

    def __contains__(self, key: object) -> bool:
        if isinstance(key, str):
            return super().__contains__(key.lower())
        return False

    def get(self, key: str, default: Any = None) -> Any:
        return super().get(key.lower(), default)


@dataclass(frozen=True)
class ASGIResponse:
    """Captured HTTP response returned by ASGITestClient."""

    status_code: int
    headers: CaseInsensitiveHeaders
    body: bytes

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    def json(self) -> Any:
        return json_mod.loads(self.body.decode("utf-8"))


class ASGITestClient:
    """Synchronous stdlib-only ASGI 3.0 client for testing FastAPI/Starlette apps."""

    def __init__(self, app: Any) -> None:
        self.app = app
        self._loop: asyncio.AbstractEventLoop | None = None

    def close(self) -> None:
        if self._loop is not None and not self._loop.is_closed():
            self._loop.close()
        self._loop = None

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def __del__(self) -> None:
        with suppress(RuntimeError):
            self.close()

    def _run(self, coro: Any) -> ASGIResponse:
        if self._loop is None or self._loop.is_closed():
            self._loop = asyncio.new_event_loop()
        return self._loop.run_until_complete(coro)

    async def _send_asgi(
        self,
        method: str,
        path: str,
        *,
        json: Any = None,
        content: str | bytes | None = None,
        headers: Mapping[str, str] | list[tuple[str, str]] | None = None,
        params: Mapping[str, Any] | None = None,
    ) -> ASGIResponse:
        if json is not None and content is not None:
            raise ValueError("Cannot specify both 'json' and 'content'")

        body_bytes = b""
        default_content_type: str | None = None
        if json is not None:
            body_bytes = json_mod.dumps(json, allow_nan=False).encode("utf-8")
            default_content_type = "application/json"
        elif content is not None:
            if isinstance(content, str):
                body_bytes = content.encode("utf-8")
                default_content_type = "application/json"
            else:
                body_bytes = bytes(content)

        split = urlsplit(path)
        query_parts: list[str] = []
        if split.query:
            query_parts.append(split.query)
        if params:
            encoded_params = urlencode(
                [
                    (k, "true" if v is True else "false" if v is False else v)
                    for k, v in params.items()
                    if v is not None
                ],
                doseq=True,
            )
            if encoded_params:
                query_parts.append(encoded_params)
        query_string = "&".join(query_parts).encode("ascii")

        raw_headers: list[tuple[bytes, bytes]] = []
        seen_names: set[str] = set()
        if headers is not None:
            header_items = headers.items() if isinstance(headers, Mapping) else headers
            for key, value in header_items:
                lower_key = str(key).lower()
                seen_names.add(lower_key)
                raw_headers.append((lower_key.encode("latin-1"), str(value).encode("latin-1")))

        if default_content_type is not None and "content-type" not in seen_names:
            raw_headers.append((b"content-type", default_content_type.encode("latin-1")))
        if body_bytes and "content-length" not in seen_names:
            raw_headers.append((b"content-length", str(len(body_bytes)).encode("latin-1")))
        if "host" not in seen_names:
            raw_headers.append((b"host", b"testserver"))

        raw_path_bytes = split.path.encode("ascii")
        scope: dict[str, Any] = {
            "type": "http",
            "asgi": {"version": "3.0", "spec_version": "2.3"},
            "http_version": "1.1",
            "method": method.upper(),
            "scheme": "http",
            "path": unquote(split.path),
            "raw_path": raw_path_bytes,
            "query_string": query_string,
            "root_path": "",
            "headers": raw_headers,
            "client": ("127.0.0.1", 12345),
            "server": ("testserver", 80),
            "state": {},
        }

        request_sent = False

        async def receive() -> dict[str, Any]:
            nonlocal request_sent
            if not request_sent:
                request_sent = True
                return {
                    "type": "http.request",
                    "body": body_bytes,
                    "more_body": False,
                }
            return {"type": "http.disconnect"}

        status_code = 500
        response_headers: list[tuple[str, str]] = []
        body_chunks: list[bytes] = []

        async def send(message: dict[str, Any]) -> None:
            nonlocal status_code
            msg_type = message.get("type")
            if msg_type == "http.response.start":
                status_code = int(message["status"])
                for k, v in message.get("headers", []):
                    response_headers.append((k.decode("latin-1").lower(), v.decode("latin-1")))
            elif msg_type == "http.response.body":
                chunk = message.get("body", b"")
                if chunk:
                    body_chunks.append(bytes(chunk))

        await self.app(scope, receive, send)
        return ASGIResponse(
            status_code=status_code,
            headers=CaseInsensitiveHeaders(response_headers),
            body=b"".join(body_chunks),
        )

    def request(
        self,
        method: str,
        path: str,
        json: Any = None,
        headers: Mapping[str, str] | list[tuple[str, str]] | None = None,
        *,
        params: Mapping[str, Any] | None = None,
        content: str | bytes | None = None,
    ) -> ASGIResponse:
        return self._run(
            self._send_asgi(
                method,
                path,
                json=json,
                content=content,
                headers=headers,
                params=params,
            )
        )

    def get(
        self,
        path: str,
        headers: Mapping[str, str] | list[tuple[str, str]] | None = None,
        *,
        params: Mapping[str, Any] | None = None,
    ) -> ASGIResponse:
        return self.request("GET", path, headers=headers, params=params)

    def put(
        self,
        path: str,
        json: Any = None,
        headers: Mapping[str, str] | list[tuple[str, str]] | None = None,
        *,
        params: Mapping[str, Any] | None = None,
        content: str | bytes | None = None,
    ) -> ASGIResponse:
        return self.request("PUT", path, json=json, headers=headers, params=params, content=content)

    def post(
        self,
        path: str,
        json: Any = None,
        headers: Mapping[str, str] | list[tuple[str, str]] | None = None,
        *,
        params: Mapping[str, Any] | None = None,
        content: str | bytes | None = None,
    ) -> ASGIResponse:
        return self.request(
            "POST", path, json=json, headers=headers, params=params, content=content
        )

    def delete(
        self,
        path: str,
        headers: Mapping[str, str] | list[tuple[str, str]] | None = None,
        *,
        params: Mapping[str, Any] | None = None,
    ) -> ASGIResponse:
        return self.request("DELETE", path, headers=headers, params=params)


__all__ = ["ASGIResponse", "ASGITestClient", "CaseInsensitiveHeaders"]
