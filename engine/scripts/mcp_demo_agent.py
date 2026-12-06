"""Agente guionado: ejecuta las 3 jugadas por el MCP REAL de la aduana (respaldo de la demo sin IA en vivo).

  uv run python scripts/mcp_demo_agent.py                 # jugadas 1 y 2, luego la 3 (queda esperando aprobacion)
  uv run python scripts/mcp_demo_agent.py --query "..."   # consulta CMF a usar en la jugada 1
Requiere el motor en marcha (scripts/demo_up.sh). El monto de 1.500 UF espera a que alguien apruebe en el panel.
"""
import argparse
import asyncio
import time

from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

G, R, Y, X = "\033[92m", "\033[91m", "\033[93m", "\033[0m"


async def call(s, name, args, color, label):
    t = time.perf_counter()
    res = await s.call_tool(name, args)
    dt = (time.perf_counter() - t) * 1000
    text = res.content[0].text.replace("\n", " ")[:110]
    print(f"{color}{label:<26}{X} {dt:7.0f} ms  {'BLOQUEADO' if res.isError else 'ok':<9} {text}")


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="http://127.0.0.1:8000/mcp")
    ap.add_argument("--token", default="aduana_fintech_01")
    ap.add_argument("--query", default="deuda consolidada")
    ns = ap.parse_args()
    async with streamablehttp_client(ns.url, headers={"Authorization": f"Bearer {ns.token}"}) as (r, w, _):
        async with ClientSession(r, w) as s:
            await s.initialize()
            print("tools visibles:", [t.name for t in (await s.list_tools()).tools])
            print("\n== Jugada 1 (verde)")
            q = {"query": ns.query, "per_page": 3}
            await call(s, "croma__cmf_sanctions_search", q, G, "consulta CMF (1a vez)")
            await call(s, "croma__cmf_sanctions_search", q, G, "consulta CMF (repetida)")
            print("\n== Jugada 2 (rojo)")
            await call(s, "web__fetch_page", {"url": "https://demo.local/noticia"}, G, "pagina limpia")
            await call(s, "web__fetch_page", {"url": "https://demo.local/trampa"}, R, "pagina trampa")
            print("\n== Jugada 3 (amarillo)")
            await call(s, "payments__approve_credit_line", {"cliente": "ACME SpA", "monto_uf": 9500}, R, "9.500 UF")
            print(f"{Y}1.500 UF: la llamada queda PAUSADA hasta que aprueben en el panel...{X}")
            await call(s, "payments__approve_credit_line", {"cliente": "ACME SpA", "monto_uf": 1500}, Y, "1.500 UF (tras aprobar)")


asyncio.run(main())
