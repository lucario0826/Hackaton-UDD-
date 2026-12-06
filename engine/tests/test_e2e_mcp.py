"""Extremo a extremo: servidor real (uvicorn) + cliente MCP real, con el perfil `soporte` (sin Croma)."""
import socket
import threading
import time

import httpx
import pytest
import uvicorn
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

from aduana.app import create_app
from aduana.config import Settings


@pytest.fixture
def server(tmp_path):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    app = create_app(Settings(data_dir=tmp_path, pack="soporte", admin_token="svc-e2e-123"))
    srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    t = threading.Thread(target=srv.run, daemon=True)
    t.start()
    for _ in range(100):
        if srv.started:
            break
        time.sleep(0.05)
    yield f"http://127.0.0.1:{port}"
    srv.should_exit = True
    t.join(5)


async def test_agente_por_mcp_con_aprobacion_humana(server):
    hdr = {"Authorization": "Bearer aduana_soporte_01"}
    async with streamablehttp_client(f"{server}/mcp", headers=hdr) as (r, w, _):
        async with ClientSession(r, w) as s:
            await s.initialize()
            names = {t.name for t in (await s.list_tools()).tools}
            assert "crm__issue_refund" in names and "crm__delete_customer" not in names  # lo no permitido ni se ve
            ok = await s.call_tool("crm__get_customer", {"customer_id": "C-1001"})
            assert not ok.isError and "Maria Soto" in ok.content[0].text
            bad = await s.call_tool("crm__get_ticket", {"ticket_id": "T-2002"})
            assert bad.isError and "injection" in bad.content[0].text.lower()
            over = await s.call_tool("crm__issue_refund", {"customer_id": "C-1001", "monto_clp": 900000})
            assert over.isError

            import asyncio
            call = asyncio.create_task(s.call_tool("crm__issue_refund", {"customer_id": "C-1001", "monto_clp": 80000}))
            adm = {"X-Admin-Token": "svc-e2e-123"}
            async with httpx.AsyncClient(base_url=server, headers=adm) as c:
                for _ in range(40):
                    pend = (await c.get("/v1/admin/approvals?estado=pendiente")).json()
                    if pend:
                        break
                    await asyncio.sleep(0.1)
                assert pend and not call.done(), "la llamada del agente debe estar pausada"
                d = await c.post(f"/v1/admin/approvals/{pend[0]['id']}/decide", json={"decision": "approve", "approver": "jefe"})
                assert d.status_code == 200
                res = await asyncio.wait_for(call, 5)
                assert "REEMBOLSADO" in res.content[0].text
                assert (await c.get("/v1/admin/integrity")).json()["valid"]
