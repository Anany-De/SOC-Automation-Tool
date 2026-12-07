"""Public live analysis with a temporary, isolated workspace per browser."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager, suppress
from dataclasses import dataclass, field
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory
import time

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.types import Receive, Scope, Send

from soc_auto.api.app import create_app
from soc_auto.config import SOCConfig

_COOKIE = "aegissoc_workspace"
_IDLE_SECONDS = 30 * 60
_MAX_WORKSPACES = 16
_MAX_INGESTS = 16
_MAX_WRITES = 64
_MAX_BODY_BYTES = 128 * 1024


@dataclass
class Workspace:
    directory: TemporaryDirectory
    app: Starlette
    touched: float = field(default_factory=time.monotonic)
    active: int = 0
    ingests: int = 0
    writes: int = 0
    write_lock: asyncio.Lock = field(default_factory=asyncio.Lock)

    @classmethod
    def open(cls) -> Workspace:
        directory = TemporaryDirectory(prefix="aegissoc-workspace-")
        path = Path(directory.name)
        try:
            app = create_app(
                SOCConfig(
                    db_path=Path(":memory:"),
                    blocked_ips_file=path / "block-requests.json",
                    alert_sink_file=path / "alerts.jsonl",
                    dry_run=True,
                    offline_enrich=True,
                ),
                guest_workspace=True,
            )
        except Exception:
            directory.cleanup()
            raise
        return cls(directory, app)

    def close(self) -> None:
        self.app.state.pipeline.close()
        self.directory.cleanup()


class WorkspaceServer:
    def __init__(self) -> None:
        self.workspaces: dict[str, Workspace] = {}
        self.lifecycle_app = Starlette(lifespan=self.lifespan)

    def expire_workspaces(self) -> None:
        cutoff = time.monotonic() - _IDLE_SECONDS
        for session, workspace in list(self.workspaces.items()):
            if workspace.active == 0 and workspace.touched <= cutoff:
                self.workspaces.pop(session).close()

    @asynccontextmanager
    async def lifespan(self, _app: Starlette):
        async def sweep() -> None:
            while True:
                await asyncio.sleep(60)
                self.expire_workspaces()

        task = asyncio.create_task(sweep())
        try:
            yield
        finally:
            task.cancel()
            with suppress(asyncio.CancelledError):
                await task
            for workspace in self.workspaces.values():
                workspace.close()
            self.workspaces.clear()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.lifecycle_app(scope, receive, send)
            return

        request = Request(scope)
        self.expire_workspaces()
        session = request.cookies.get(_COOKIE, "")
        workspace = self.workspaces.get(session)
        new_cookie = None
        if workspace is None:
            if request.method != "GET" or request.url.path != "/":
                await JSONResponse(
                    {"error": "Workspace expired. Reload the dashboard to start a new workspace."},
                    status_code=401,
                )(scope, receive, send)
                return
            if len(self.workspaces) >= _MAX_WORKSPACES:
                await JSONResponse({"error": "All workspaces are busy. Try again later."}, 503)(
                    scope, receive, send
                )
                return
            session = secrets.token_urlsafe(32)
            workspace = self.workspaces[session] = Workspace.open()
            cookie_response = Response()
            cookie_response.set_cookie(
                _COOKIE, session, httponly=True, secure=request.url.scheme == "https", samesite="strict"
            )
            new_cookie = cookie_response.headers["set-cookie"].encode("latin-1")

        write_request = request.method not in {"GET", "HEAD", "OPTIONS"}
        if write_request:
            origin = request.headers.get("origin")
            if origin and origin != f"{request.url.scheme}://{request.url.netloc}":
                await JSONResponse({"error": "Request origin does not match this workspace."}, 403)(
                    scope, receive, send
                )
                return

        async def send_workspace(message):
            if message["type"] == "http.response.start":
                headers = [
                    (key, value) for key, value in message.get("headers", []) if key != b"cache-control"
                ]
                headers.append((b"cache-control", b"no-store"))
                if new_cookie is not None:
                    headers.append((b"set-cookie", new_cookie))
                message = {**message, "headers": headers}
            await send(message)

        scoped_request = {**scope, "aegissoc.max_body_bytes": _MAX_BODY_BYTES}
        workspace.active += 1
        try:
            if not write_request:
                await workspace.app(scoped_request, receive, send_workspace)
                return

            if workspace.write_lock.locked():
                await JSONResponse({"error": "Another workspace action is running."}, 409)(
                    scope, receive, send_workspace
                )
                return
            async with workspace.write_lock:
                if request.method == "POST" and request.url.path == "/api/v1/workspace/reset":
                    if workspace.active > 1:
                        response = JSONResponse({"error": "Wait until current requests finish."}, 409)
                    else:
                        self.workspaces.pop(session)
                        workspace.close()
                        response = Response(status_code=204)
                        response.delete_cookie(_COOKIE, httponly=True, samesite="strict")
                    await response(scope, receive, send_workspace)
                    return
                if workspace.writes >= _MAX_WRITES:
                    await JSONResponse({"error": "Workspace action limit reached. Clear it to continue."}, 429)(
                        scope, receive, send_workspace
                    )
                    return
                workspace.writes += 1
                if request.method == "POST" and request.url.path.rstrip("/") == "/api/v1/ingest":
                    if workspace.ingests >= _MAX_INGESTS:
                        await JSONResponse(
                            {"error": "Upload limit reached. Clear the workspace to continue."}, 429
                        )(scope, receive, send_workspace)
                        return
                    workspace.ingests += 1
                await workspace.app(scoped_request, receive, send_workspace)
        finally:
            workspace.active -= 1
            workspace.touched = time.monotonic()


def create_workspace_app() -> WorkspaceServer:
    return WorkspaceServer()
