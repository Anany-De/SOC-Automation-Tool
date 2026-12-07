"""Starlette ASGI REST API, OpenAPI/Swagger UI, SSE live stream, and SOC Web Dashboard."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager, suppress
import hmac
import json
import logging
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from starlette.applications import Starlette
from starlette.exceptions import HTTPException
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import FileResponse, HTMLResponse, JSONResponse, StreamingResponse
from starlette.routing import Route

from soc_auto import __version__
from soc_auto.collector import LogTail
from soc_auto.config import SOCConfig
from soc_auto.demo import generate_demo_logs
from soc_auto.models import Alert, Severity
from soc_auto.pipeline import SOCPipeline

_LOGGER = logging.getLogger(__name__)
_MAX_BODY_BYTES = 2 * 1024 * 1024
_STATIC_DIR = Path(__file__).parent / "static"


class SSEBroadcaster:
    """In-memory pub/sub for Server-Sent Events dashboard updates."""

    def __init__(self) -> None:
        self._subscribers: set[asyncio.Queue[str]] = set()

    def subscribe(self) -> asyncio.Queue[str]:
        q: asyncio.Queue[str] = asyncio.Queue(maxsize=64)
        self._subscribers.add(q)
        return q

    def unsubscribe(self, q: asyncio.Queue[str]) -> None:
        self._subscribers.discard(q)

    def publish(self, event_name: str, payload: dict[str, Any]) -> None:
        msg = f"event: {event_name}\ndata: {json.dumps(payload)}\n\n"
        for q in list(self._subscribers):
            try:
                q.put_nowait(msg)
            except asyncio.QueueFull:
                pass


def _authorize(request: Request, config: SOCConfig) -> JSONResponse | None:
    if not config.api_token:
        return None
    auth = request.headers.get("Authorization", "")
    prefix = "Bearer "
    if not auth.startswith(prefix):
        return JSONResponse({"error": "Missing Bearer token"}, status_code=401)
    token = auth[len(prefix) :].strip()
    if not hmac.compare_digest(token.encode(), config.api_token.encode()):
        return JSONResponse({"error": "Invalid API token"}, status_code=403)
    return None


async def _read_json(request: Request, *, optional: bool = False) -> dict[str, Any]:
    max_bytes = request.scope.get("aegissoc.max_body_bytes", _MAX_BODY_BYTES)
    content = bytearray()
    async for chunk in request.stream():
        if len(content) + len(chunk) > max_bytes:
            raise HTTPException(413, f"Request body exceeds {max_bytes // 1024} KiB")
        content.extend(chunk)
    if optional and not content:
        return {}
    try:
        body = json.loads(content)
    except (ValueError, RecursionError) as exc:
        raise HTTPException(400, "Invalid JSON body") from exc
    if not isinstance(body, dict):
        raise HTTPException(400, "Expected a JSON object")
    return body


def _limit(request: Request) -> int:
    try:
        limit = int(request.query_params.get("limit", "100"))
    except ValueError as exc:
        raise HTTPException(400, "limit must be an integer") from exc
    return min(max(limit, 1), 500)


def _flag(body: dict[str, Any], name: str, default: bool) -> bool:
    value = body.get(name, default)
    if not isinstance(value, bool):
        raise HTTPException(400, f"'{name}' must be a boolean")
    return value


async def _http_error(_request: Request, exc: HTTPException) -> JSONResponse:
    return JSONResponse({"error": exc.detail}, status_code=exc.status_code, headers=exc.headers)


def _build_openapi_spec() -> dict[str, Any]:
    spec = {
        "openapi": "3.1.0",
        "info": {
            "title": "AegisSOC — SOC Automation Platform API",
            "version": __version__,
            "description": "REST API for log ingestion, detection correlation, threat intel enrichment, SOAR playbooks, and incident case management.",
        },
        "paths": {
            "/api/v1/health": {"get": {"summary": "Health check", "responses": {"200": {"description": "OK"}}}},
            "/api/v1/stats": {"get": {"summary": "Dashboard metrics", "responses": {"200": {"description": "Stats JSON"}}}},
            "/api/v1/ingest": {"post": {"summary": "Ingest raw security logs", "responses": {"200": {"description": "Pipeline summary"}}}},
            "/api/v1/demo": {"post": {"summary": "Run multi-stage attack simulation", "responses": {"200": {"description": "Simulation summary"}}}},
            "/api/v1/events": {"get": {"summary": "List normalized events", "responses": {"200": {"description": "Event list"}}}},
            "/api/v1/alerts": {"get": {"summary": "List detection alerts", "responses": {"200": {"description": "Alert list"}}}},
            "/api/v1/incidents": {"get": {"summary": "List incident cases", "responses": {"200": {"description": "Incident list"}}}},
            "/api/v1/incidents/{incident_id}": {
                "get": {"summary": "Get incident details", "responses": {"200": {"description": "Incident"}}},
                "patch": {"summary": "Update incident status/assignee/note", "responses": {"200": {"description": "Updated"}}},
            },
            "/api/v1/enrich": {"post": {"summary": "Enrich IOC via Threat Intel", "responses": {"200": {"description": "Enrichment result"}}}},
            "/api/v1/rules": {"get": {"summary": "List YAML detection rules", "responses": {"200": {"description": "Rules"}}}},
            "/api/v1/playbooks": {"get": {"summary": "List SOAR playbooks & runs", "responses": {"200": {"description": "Playbooks"}}}},
            "/api/v1/playbooks/{playbook_id}/run": {"post": {"summary": "Execute SOAR playbook", "responses": {"200": {"description": "Playbook run"}}}},
            "/api/v1/blocklist": {"get": {"summary": "List blocked IOCs", "responses": {"200": {"description": "Blocklist"}}}},
            "/api/v1/audit": {"get": {"summary": "List SOC audit trail", "responses": {"200": {"description": "Audit log"}}}},
        },
    }

    spec["components"] = {"securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"}}}
    spec["security"] = [{"bearerAuth": []}]
    spec["paths"]["/api/v1/health"]["get"]["security"] = []
    return spec


def create_app(
    config: SOCConfig | None = None, *, portfolio_demo: bool = False, guest_workspace: bool = False
) -> Starlette:
    """Create configured Starlette ASGI application."""
    if portfolio_demo:
        cfg = SOCConfig(
            db_path=Path(":memory:"), offline_enrich=True, dry_run=True,
        )
    else:
        cfg = config or SOCConfig.from_env()
    pipeline = SOCPipeline(cfg)
    broadcaster = SSEBroadcaster()

    tails = [LogTail(path, from_start=cfg.watch_from_start) for path in cfg.watch_paths]
    collector_errors: set[Path] = set()

    async def collect_logs() -> None:
        while True:
            for tail in tails:
                try:
                    if not tail.path.is_file():
                        collector_errors.add(tail.path)
                    chunk = tail.read()
                    if chunk:
                        summary = await pipeline.process_text(chunk)
                        broadcaster.publish("update", {"type": "collector", "alerts": summary.alerts_triggered})
                    if tail.path.is_file():
                        collector_errors.discard(tail.path)
                except Exception:
                    if tail.path not in collector_errors:
                        _LOGGER.exception("Error collecting logs from %s", tail.path)
                    collector_errors.add(tail.path)
            await asyncio.sleep(1)

    @asynccontextmanager
    async def lifespan(_app: Starlette):
        collector = asyncio.create_task(collect_logs()) if tails else None
        try:
            if portfolio_demo:
                with TemporaryDirectory(prefix="aegissoc-portfolio-") as directory:
                    cfg.blocked_ips_file = Path(directory) / "blocks.json"
                    cfg.alert_sink_file = Path(directory) / "alerts.jsonl"
                    await pipeline.process_text(generate_demo_logs(), dry_run=True)
                    yield
            else:
                yield
        finally:
            if collector is not None:
                collector.cancel()
                with suppress(asyncio.CancelledError):
                    await collector
            for tail in tails:
                tail.close()
            pipeline.close()

    async def dashboard(_request: Request) -> HTMLResponse:
        index_file = _STATIC_DIR / "index.html"
        return HTMLResponse(index_file.read_text(encoding="utf-8"), headers={"Cache-Control": "no-store"})

    async def manifest(_request: Request) -> FileResponse:
        return FileResponse(_STATIC_DIR / "manifest.webmanifest", media_type="application/manifest+json")

    async def icon(request: Request) -> FileResponse:
        size = request.path_params["size"]
        if size not in (192, 512):
            raise HTTPException(404)
        return FileResponse(_STATIC_DIR / f"icon-{size}.png", media_type="image/png")

    async def health(_request: Request) -> JSONResponse:
        return JSONResponse(
            {
                "status": "ok",
                "version": __version__,
                "dry_run": cfg.dry_run,
                "auth_required": bool(cfg.api_token),
                "portfolio_demo": portfolio_demo,
                "guest_workspace": guest_workspace,
                "collectors": len(tails),
                "collector_errors": len(collector_errors),
                "rules_loaded": len(pipeline.rules),
                "playbooks_loaded": len(pipeline.playbooks),
            }
        )

    async def stats(_request: Request) -> JSONResponse:
        return JSONResponse(pipeline.db.get_stats())

    async def ingest(request: Request) -> JSONResponse:
        body = await _read_json(request)
        raw_logs = body.get("logs", "")
        if isinstance(raw_logs, list) and all(isinstance(line, str) for line in raw_logs):
            raw_logs = "\n".join(raw_logs)
        if not isinstance(raw_logs, str) or not raw_logs.strip():
            return JSONResponse({"error": "'logs' payload cannot be empty"}, status_code=400)

        summary = await pipeline.process_text(
            raw_logs,
            enrich=_flag(body, "enrich", True),
            run_playbooks=_flag(body, "run_playbooks", True),
            dry_run=_flag(body, "dry_run", cfg.dry_run) or cfg.dry_run,
        )
        data = summary.to_dict()
        broadcaster.publish("update", {"type": "ingest", "alerts": summary.alerts_triggered})
        return JSONResponse(data)

    async def run_demo(request: Request) -> JSONResponse:
        await _read_json(request, optional=True)
        summary = await pipeline.process_text(
            generate_demo_logs(),
            enrich=True,
            run_playbooks=True,
            dry_run=True,
        )
        broadcaster.publish("update", {"type": "demo", "alerts": summary.alerts_triggered})
        return JSONResponse(summary.to_dict())

    async def list_events(request: Request) -> JSONResponse:
        limit = _limit(request)
        src = request.query_params.get("source_type")
        return JSONResponse({"events": pipeline.db.list_events(limit=limit, source_type=src)})

    async def list_alerts(request: Request) -> JSONResponse:
        limit = _limit(request)
        sev = request.query_params.get("severity")
        return JSONResponse({"alerts": pipeline.db.list_alerts(limit=limit, severity=sev)})

    async def list_incidents(request: Request) -> JSONResponse:
        limit = _limit(request)
        status = request.query_params.get("status")
        return JSONResponse({"incidents": pipeline.db.list_incidents(status=status, limit=limit)})

    async def get_incident(request: Request) -> JSONResponse:
        inc_id = request.path_params["incident_id"]
        inc = pipeline.db.get_incident(inc_id)
        if not inc:
            return JSONResponse({"error": "Incident not found"}, status_code=404)
        linked_alerts = [
            a for aid in inc["alert_ids"] if (a := pipeline.db.get_alert(aid)) is not None
        ]
        return JSONResponse({"incident": inc, "alerts": linked_alerts})

    async def patch_incident(request: Request) -> JSONResponse:
        inc_id = request.path_params["incident_id"]
        body = await _read_json(request)
        for field in ("status", "assignee", "note", "author"):
            if body.get(field) is not None and not isinstance(body[field], str):
                raise HTTPException(400, f"'{field}' must be a string")
        try:
            updated = pipeline.db.update_incident(
                inc_id,
                status=body.get("status"),
                assignee=body.get("assignee"),
                note=body.get("note"),
                author=str(body.get("author") or "analyst"),
            )
        except ValueError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
        if not updated:
            return JSONResponse({"error": "Incident not found"}, status_code=404)
        broadcaster.publish("update", {"type": "incident_updated", "incident_id": inc_id})
        return JSONResponse({"incident": updated})

    async def enrich_ioc(request: Request) -> JSONResponse:
        body = await _read_json(request)
        ioc = body.get("ioc", "")
        if not isinstance(ioc, str) or not ioc.strip():
            return JSONResponse({"error": "'ioc' is required"}, status_code=400)
        ioc_type = body.get("ioc_type")
        if ioc_type is not None and ioc_type not in ("ip", "domain", "url", "md5", "sha1", "sha256"):
            raise HTTPException(400, "Invalid IOC type")
        res = await pipeline.enrichment.enrich_ioc(ioc.strip(), ioc_type=ioc_type)
        return JSONResponse(res.to_dict())

    async def list_rules(_request: Request) -> JSONResponse:
        rules_out = [
            {
                "rule_id": r.rule_id,
                "title": r.title,
                "description": r.description,
                "severity": r.severity.value,
                "mitre_tactic": r.mitre_tactic,
                "mitre_technique": r.mitre_technique,
                "tags": r.tags,
                "correlation_type": r.correlation.get("type") if r.correlation else "signature",
            }
            for r in pipeline.rules
        ]
        return JSONResponse({"rules": rules_out})

    async def list_playbooks(_request: Request) -> JSONResponse:
        pbs = [
            {
                "playbook_id": pb.playbook_id,
                "name": pb.name,
                "description": pb.description,
                "triggers": pb.triggers,
                "steps": [{"name": s.name, "action": s.action, "when": s.when} for s in pb.steps],
            }
            for pb in pipeline.playbooks
        ]
        runs = pipeline.db.list_playbook_runs(limit=50)
        return JSONResponse({"playbooks": pbs, "runs": runs})

    async def run_playbook_endpoint(request: Request) -> JSONResponse:
        pb_id = request.path_params["playbook_id"]
        pb = next((p for p in pipeline.playbooks if p.playbook_id == pb_id), None)
        if not pb:
            return JSONResponse({"error": "Playbook not found"}, status_code=404)

        body = await _read_json(request)
        alert_id = str(body.get("alert_id", "")).strip()
        alert_dict = pipeline.db.get_alert(alert_id)
        if not alert_dict:
            return JSONResponse({"error": "Alert not found"}, status_code=404)

        alert_obj = Alert(
            alert_id=alert_dict["alert_id"],
            rule_id=alert_dict["rule_id"],
            title=alert_dict["title"],
            description=alert_dict["description"],
            severity=Severity.from_str(alert_dict["severity"]),
            risk_score=alert_dict["risk_score"],
            mitre_tactic=alert_dict["mitre_tactic"],
            mitre_technique=alert_dict["mitre_technique"],
            src_ip=alert_dict["src_ip"],
            dst_ip=alert_dict["dst_ip"],
            user=alert_dict["user"],
            hostname=alert_dict["hostname"],
            event_count=alert_dict["event_count"],
            fingerprint=alert_dict["fingerprint"],
            first_seen=alert_dict["first_seen"],
            last_seen=alert_dict["last_seen"],
            iocs=alert_dict["iocs"],
            enrichments=alert_dict["enrichments"],
            sample_events=alert_dict["sample_events"],
            tags=alert_dict["tags"],
            incident_id=alert_dict["incident_id"],
        )
        run = await pipeline.playbook_engine.run_playbook(
            pb, alert_obj, dry_run=_flag(body, "dry_run", cfg.dry_run) or cfg.dry_run
        )
        broadcaster.publish("update", {"type": "playbook_run", "run_id": run.run_id})
        return JSONResponse(run.to_dict())

    async def list_blocklist(_request: Request) -> JSONResponse:
        return JSONResponse({"blocked_iocs": pipeline.db.list_blocked_iocs()})

    async def list_audit(request: Request) -> JSONResponse:
        limit = _limit(request)
        return JSONResponse({"audit_log": pipeline.db.list_audit_log(limit=limit)})

    async def stream_events(_request: Request) -> StreamingResponse:
        q = broadcaster.subscribe()

        async def event_gen():
            try:
                yield f"event: connected\ndata: {json.dumps({'status': 'connected'})}\n\n"
                while True:
                    try:
                        msg = await asyncio.wait_for(q.get(), timeout=20.0)
                        yield msg
                    except asyncio.TimeoutError:
                        yield ": keepalive\n\n"
            finally:
                broadcaster.unsubscribe(q)

        return StreamingResponse(event_gen(), media_type="text/event-stream")

    async def openapi_spec(_request: Request) -> JSONResponse:
        spec = _build_openapi_spec()
        if portfolio_demo:
            spec["paths"] = {
                path: {"get": operations["get"]}
                for path, operations in spec["paths"].items() if "get" in operations
            }
            spec["security"] = []
        return JSONResponse(spec)

    async def swagger_ui(_request: Request) -> HTMLResponse:
        html = """<!DOCTYPE html>
<html>
<head>
  <title>AegisSOC API Docs</title>
  <link rel="stylesheet" href="https://unpkg.com/swagger-ui-dist@5/swagger-ui.css">
</head>
<body>
  <div id="swagger-ui"></div>
  <script src="https://unpkg.com/swagger-ui-dist@5/swagger-ui-bundle.js"></script>
  <script>SwaggerUIBundle({url: '/openapi.json', dom_id: '#swagger-ui'});</script>
</body>
</html>"""
        return HTMLResponse(html)

    routes = [
        Route("/", dashboard, methods=["GET"]),
        Route("/manifest.webmanifest", manifest, methods=["GET"]),
        Route("/icon-{size:int}.png", icon, methods=["GET"]),
        Route("/docs", swagger_ui, methods=["GET"]),
        Route("/openapi.json", openapi_spec, methods=["GET"]),
        Route("/api/v1/health", health, methods=["GET"]),
        Route("/api/v1/stats", stats, methods=["GET"]),
        Route("/api/v1/ingest", ingest, methods=["POST"]),
        Route("/api/v1/demo", run_demo, methods=["POST"]),
        Route("/api/v1/events", list_events, methods=["GET"]),
        Route("/api/v1/alerts", list_alerts, methods=["GET"]),
        Route("/api/v1/incidents", list_incidents, methods=["GET"]),
        Route("/api/v1/incidents/{incident_id}", get_incident, methods=["GET"]),
        Route("/api/v1/incidents/{incident_id}", patch_incident, methods=["PATCH"]),
        Route("/api/v1/enrich", enrich_ioc, methods=["POST"]),
        Route("/api/v1/rules", list_rules, methods=["GET"]),
        Route("/api/v1/playbooks", list_playbooks, methods=["GET"]),
        Route("/api/v1/playbooks/{playbook_id}/run", run_playbook_endpoint, methods=["POST"]),
        Route("/api/v1/blocklist", list_blocklist, methods=["GET"]),
        Route("/api/v1/audit", list_audit, methods=["GET"]),
        Route("/api/v1/stream", stream_events, methods=["GET"]),
    ]

    if guest_workspace:
        routes = [
            route for route in routes if route.path not in {
                "/docs", "/openapi.json", "/api/v1/demo", "/api/v1/stream",
                "/api/v1/playbooks/{playbook_id}/run",
            }
        ]
    if portfolio_demo:
        routes = [
            route for route in routes
            if "GET" in route.methods and route.path != "/api/v1/stream"
        ]

    app = Starlette(
        debug=False, routes=routes, lifespan=lifespan, exception_handlers={HTTPException: _http_error}
    )

    async def protect_api(request: Request, call_next):
        path = request.url.path.rstrip("/")
        if path.startswith("/api/v1/") and path != "/api/v1/health":
            if error := _authorize(request, cfg):
                return error
            response = await call_next(request)
            response.headers["Cache-Control"] = "no-store"
            return response
        return await call_next(request)

    app.add_middleware(BaseHTTPMiddleware, dispatch=protect_api)
    app.state.pipeline = pipeline
    app.state.config = cfg
    return app
