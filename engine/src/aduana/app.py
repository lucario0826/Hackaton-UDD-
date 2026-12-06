"""App FastAPI: /mcp (gateway MCP), /v1/execute (REST/hooks) y /v1/admin/* (API del panel)."""
from __future__ import annotations

import asyncio
import contextlib
import hmac
import json

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse

from .config import Settings
from .core import Aduana
from .gateway_mcp import McpAuth, build_mcp
from .schemas import DecideRequest, ExecuteRequest


def create_app(settings: Settings | None = None) -> FastAPI:
    aduana = Aduana(settings)
    _, manager = build_mcp(aduana)

    @contextlib.asynccontextmanager
    async def lifespan(_: FastAPI):
        async with manager.run():
            yield

    app = FastAPI(title="Aduana para Agentes", version="0.1.0", lifespan=lifespan)
    app.add_middleware(CORSMiddleware, allow_origins=["http://localhost:5173", "http://localhost:3000"],
                       allow_methods=["*"], allow_headers=["*"])
    app.state.aduana = aduana
    app.mount("/mcp", McpAuth(aduana, manager))  # cliente: http://localhost:8000/mcp/

    def agent_from_header(authorization: str | None = Header(default=None)):
        token = authorization[7:] if authorization and authorization.lower().startswith("bearer ") else None
        agent = aduana.registry.authenticate(token)
        if agent is None:
            raise HTTPException(401, "Token de aduana invalido o ausente")
        return agent

    def admin(x_admin_token: str | None = Header(default=None)):
        if not x_admin_token or not hmac.compare_digest(x_admin_token, aduana.s.admin_token):
            raise HTTPException(401, "Admin token requerido (header X-Admin-Token)")

    @app.get("/health")
    def health():
        return {"ok": True, "offline": aduana.s.offline}

    @app.post("/v1/execute")
    async def execute(req: ExecuteRequest, agent=Depends(agent_from_header)):
        return (await aduana.execute(agent, req.tool, req.args, req.wait)).as_dict()

    # --- API del panel ---
    @app.get("/v1/admin/overview", dependencies=[Depends(admin)])
    def overview():
        return aduana.overview()

    @app.get("/v1/admin/events", dependencies=[Depends(admin)])
    def events(since: int = 0, limit: int = 200):
        return aduana.store.events(since, limit)

    @app.get("/v1/admin/stream", dependencies=[Depends(admin)])
    async def stream(since: int = 0):
        async def gen():
            last = since
            while True:
                for e in aduana.store.events(last, 100):
                    last = max(last, e.get("seq", last))
                    yield f"data: {json.dumps(e, ensure_ascii=False)}\n\n"
                await asyncio.sleep(0.5)
        return StreamingResponse(gen(), media_type="text/event-stream")

    @app.get("/v1/admin/approvals", dependencies=[Depends(admin)])
    def approvals(estado: str | None = None):
        return aduana.store.approvals(estado)

    @app.post("/v1/admin/approvals/{aid}/decide", dependencies=[Depends(admin)])
    async def decide(aid: str, body: DecideRequest):
        try:
            return (await aduana.decide(aid, body.decision, body.approver)).as_dict()
        except KeyError:
            raise HTTPException(404, "Aprobacion no encontrada")

    @app.post("/v1/admin/agents/{agent_id}/revoke", dependencies=[Depends(admin)])
    def revoke(agent_id: str):
        if agent_id not in aduana.registry.agents:
            raise HTTPException(404, "Agente no encontrado")
        aduana.store.revoke(agent_id)
        return {"agent": agent_id, "revoked": True}

    @app.post("/v1/admin/agents/{agent_id}/restore", dependencies=[Depends(admin)])
    def restore(agent_id: str):
        aduana.store.restore(agent_id)
        return {"agent": agent_id, "revoked": False}

    @app.get("/v1/admin/integrity", dependencies=[Depends(admin)])
    def integrity():
        return aduana.integrity()

    @app.get("/v1/admin/evidence", dependencies=[Depends(admin)])
    def evidence():
        return aduana.evidence()

    def demo_only():
        if not aduana.s.demo:
            raise HTTPException(403, "Solo disponible con ADUANA_DEMO=1")

    @app.post("/v1/admin/demo/reset", dependencies=[Depends(admin), Depends(demo_only)])
    def demo_reset():
        return aduana.reset_demo()

    @app.post("/v1/admin/demo/tamper", dependencies=[Depends(admin), Depends(demo_only)])
    def demo_tamper():
        try:
            return aduana.tamper()
        except ValueError as exc:
            raise HTTPException(409, str(exc))

    @app.post("/v1/admin/demo/restore", dependencies=[Depends(admin), Depends(demo_only)])
    def demo_restore():
        return aduana.restore()

    return app




def main() -> None:
    import uvicorn
    app = create_app()
    s = app.state.aduana.s
    print(f"\n  Aduana lista en http://127.0.0.1:8000  (MCP: /mcp)\n  Admin token {'(generado)' if s.admin_token_generated else '(de .env)'}: {s.admin_token}\n"
          "  Panel/API admin: header X-Admin-Token. Define ADUANA_ADMIN_TOKEN en engine/.env para fijarlo.\n")
    uvicorn.run(app, host="127.0.0.1", port=8000)


if __name__ == "__main__":
    main()
