"""FastAPI control plane, OpenAI-compatible firewall proxy, and WebSocket hub."""

from __future__ import annotations

import asyncio
import json
import re
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles

from llmgate.config import load_suite_config
from llmgate.providers import build_provider
from llmgate.redteam import build_demo_provider, run_redteam
from llmgate.runner import run_suite
from llmgate.scorecard import render_redteam_svg
from llmgate.server.guard_engine import LoopTracker, inspect_and_forward_chat
from llmgate.storage import FirewallPolicy, GateStore

DEFAULT_STATIC_DIR = Path(__file__).resolve().parent / "static"


class LiveHub:
    """Tracks active WebSocket dashboard subscribers."""

    def __init__(self) -> None:
        self._clients: set[WebSocket] = set()

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        self._clients.add(ws)

    def disconnect(self, ws: WebSocket) -> None:
        self._clients.discard(ws)

    async def broadcast(self, event_type: str, data: Any) -> None:
        if not self._clients:
            return
        payload = json.dumps({"type": event_type, "data": data})
        dead: list[WebSocket] = []
        for ws in list(self._clients):
            try:
                await ws.send_text(payload)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self._clients.discard(ws)


def _optional_str_field(
    body: dict[str, Any], key: str, default: str, *, allow_blank: bool = False
) -> str:
    raw = body.get(key)
    if raw is None:
        return default
    if not isinstance(raw, str):
        raise HTTPException(status_code=400, detail=f"{key} must be a string")
    if allow_blank:
        return raw
    return raw.strip() or default


async def _read_json_dict(request: Request, *, allow_empty: bool = False) -> dict[str, Any]:
    raw_body = await request.body()
    if not raw_body.strip():
        if allow_empty:
            return {}
        raise HTTPException(status_code=400, detail="Request body must be valid JSON")
    try:
        parsed = json.loads(raw_body)
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Request body must be valid JSON") from exc
    if not isinstance(parsed, dict):
        raise HTTPException(status_code=400, detail="Request body must be a JSON object")
    return parsed


def create_app(
    *,
    store: GateStore | None = None,
    upstream_url: str = "demo",
    upstream_api_key_env: str | None = "OPENAI_API_KEY",
    static_dir: Path | None = None,
) -> FastAPI:
    """Create the FastAPI application serving API, proxy, WebSocket, and React UI."""
    gate_store = store or GateStore()
    hub = LiveHub()
    loop_tracker = LoopTracker()
    ui_dir = static_dir or DEFAULT_STATIC_DIR

    app = FastAPI(title="llmgate Control Plane", version="0.2.0")
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return {"status": "ok", "upstream": upstream_url, "ui_bundled": ui_dir.exists()}

    @app.get("/api/overview")
    def overview() -> dict[str, Any]:
        return gate_store.get_overview()

    @app.get("/api/events")
    def list_events(limit: int = 100) -> list[dict[str, Any]]:
        try:
            return gate_store.list_proxy_events(limit=limit)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.delete("/api/events")
    async def clear_events() -> dict[str, str]:
        gate_store.clear_proxy_events()
        loop_tracker.reset()
        await hub.broadcast("events_cleared", {})
        return {"status": "cleared"}

    @app.get("/api/policy")
    def get_policy() -> dict[str, Any]:
        return gate_store.get_policy().to_dict()

    @app.put("/api/policy")
    async def update_policy(request: Request) -> dict[str, Any]:
        body = await _read_json_dict(request)
        try:
            policy = FirewallPolicy.from_dict(body)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        saved = gate_store.set_policy(policy)
        await hub.broadcast("policy_updated", saved.to_dict())
        return saved.to_dict()

    @app.get("/api/evals")
    def list_evals() -> list[dict[str, Any]]:
        return gate_store.list_eval_runs(limit=30)

    @app.post("/api/evals/run-demo")
    async def run_demo_eval() -> dict[str, Any]:
        repo_root = Path(__file__).resolve().parents[3]
        examples = [
            repo_root / "examples" / "rag_groundedness.yaml",
            repo_root / "examples" / "security_guardrails.yaml",
        ]
        saved: list[dict[str, Any]] = []
        try:
            for path in examples:
                if not path.exists():
                    continue
                cfg = load_suite_config(path)
                report = (await asyncio.to_thread(run_suite, cfg)).to_dict()
                run_id = gate_store.save_eval_run(report)
                saved.append({"id": run_id, **report})
        except (FileNotFoundError, ValueError, RuntimeError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        await hub.broadcast("eval_completed", {"count": len(saved)})
        return {"runs": saved}

    @app.get("/api/redteam")
    def list_redteam() -> list[dict[str, Any]]:
        return gate_store.list_redteam_runs(limit=30)

    @app.post("/api/redteam/run")
    async def execute_redteam(request: Request) -> dict[str, Any]:
        body = await _read_json_dict(request, allow_empty=True)
        profile = _optional_str_field(body, "profile", "hardened")

        provider_name = body.get("provider")
        if provider_name is not None and not isinstance(provider_name, str):
            raise HTTPException(status_code=400, detail="provider must be a string")

        chosen_model = _optional_str_field(body, "model", "gpt-4o-mini")

        try:
            if provider_name and provider_name != "demo":
                provider = build_provider(provider_name, model=chosen_model)
            else:
                provider = build_demo_provider(profile)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        try:
            report_dict = (await asyncio.to_thread(run_redteam, provider)).to_dict()
        except RuntimeError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc
        run_id = gate_store.save_redteam_run(report_dict)
        result = {"id": run_id, **report_dict}
        await hub.broadcast("redteam_completed", result)
        return result

    @app.get("/api/redteam/{run_id}/svg")
    def download_redteam_svg(run_id: str) -> Response:
        run_data = gate_store.get_redteam_run(run_id)
        if run_data is None:
            raise HTTPException(status_code=404, detail="Red-team run not found")
        svg = render_redteam_svg(run_data)
        safe_id = re.sub(r"[^A-Za-z0-9._-]+", "-", run_id).strip("-") or "report"
        return Response(
            content=svg,
            media_type="image/svg+xml",
            headers={"Content-Disposition": f'inline; filename="llmgate-{safe_id}.svg"'},
        )

    @app.post("/api/proxy/simulate")
    async def simulate_proxy(request: Request) -> JSONResponse:
        body = await _read_json_dict(request, allow_empty=True)
        raw_prompt = _optional_str_field(
            body, "prompt", "What is our uptime SLA?", allow_blank=True
        )
        model = _optional_str_field(body, "model", "gpt-4o-mini")

        payload = {
            "model": model,
            "messages": [{"role": "user", "content": raw_prompt}],
        }
        try:
            status_code, resp_json, event = await asyncio.to_thread(
                inspect_and_forward_chat,
                payload,
                store=gate_store,
                upstream_url=upstream_url,
                upstream_api_key_env=upstream_api_key_env,
                loop_tracker=loop_tracker,
            )
        except RuntimeError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc
        await hub.broadcast("proxy_event", event)
        return JSONResponse(
            status_code=200,
            content={"http_status": status_code, "response": resp_json, "event": event},
        )

    @app.post("/v1/chat/completions")
    async def proxy_chat_completions(request: Request) -> JSONResponse:
        payload = await _read_json_dict(request)
        try:
            status_code, resp_json, event = await asyncio.to_thread(
                inspect_and_forward_chat,
                payload,
                store=gate_store,
                upstream_url=upstream_url,
                upstream_api_key_env=upstream_api_key_env,
                loop_tracker=loop_tracker,
            )
        except RuntimeError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc
        await hub.broadcast("proxy_event", event)
        return JSONResponse(status_code=status_code, content=resp_json)

    @app.websocket("/ws/live")
    async def ws_live(websocket: WebSocket) -> None:
        await hub.connect(websocket)
        try:
            while True:
                await websocket.receive_text()
        except WebSocketDisconnect:
            hub.disconnect(websocket)

    assets_dir = ui_dir / "assets"
    if assets_dir.exists():
        app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

    @app.get("/{full_path:path}", response_model=None)
    def serve_spa(full_path: str) -> FileResponse | HTMLResponse:
        index_file = ui_dir / "index.html"
        if index_file.exists():
            if "\x00" not in full_path:
                try:
                    candidate = (ui_dir / full_path).resolve()
                except (OSError, ValueError):
                    candidate = None
                if (
                    full_path
                    and candidate is not None
                    and candidate.is_file()
                    and ui_dir.resolve() in candidate.parents
                ):
                    return FileResponse(str(candidate))
            return FileResponse(str(index_file))
        return HTMLResponse(
            "<html><body style='background:#0b1120;color:#e2e8f0;font-family:sans-serif;"
            "padding:2rem'><h1>llmgate API running</h1>"
            "<p>Static dashboard bundle not found. Run <code>npm run build</code> in "
            "<code>web/</code> to build the UI.</p></body></html>"
        )

    return app
