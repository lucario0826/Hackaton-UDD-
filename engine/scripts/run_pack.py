"""Agente guionado de un perfil de cliente: ejecuta policies/packs/<pack>/plays.yaml por el MCP REAL de la aduana.

  uv run python scripts/run_pack.py soporte            # motor levantado con: scripts/demo_up.sh --pack soporte
Las jugadas que esperan aprobacion quedan pausadas en segundo plano; se aprueban en el panel (codigo de tu app).
"""
import argparse
import asyncio
import sys
import time
from pathlib import Path

import yaml
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

G, R, Y, X = "\033[92m", "\033[91m", "\033[93m", "\033[0m"
BASE = Path(__file__).resolve().parents[1] / "policies" / "packs"


async def one(url, token, play, tag):
    async with streamablehttp_client(url, headers={"Authorization": f"Bearer {token}"}) as (r, w, _):
        async with ClientSession(r, w) as s:
            await s.initialize()
            t = time.perf_counter()
            res = await s.call_tool(play["tool"].replace(".", "__", 1), play["args"])
            ms = (time.perf_counter() - t) * 1000
    text = res.content[0].text.replace("\n", " ")[:100]
    color = R if res.isError else (Y if "PENDING" in text else G)
    print(f"{color}{play['n']:>2} {tag:<11}{X} {ms:7.0f} ms  {text}\n   ↳ {play['say']}", flush=True)


async def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("pack")
    ap.add_argument("--url", default="http://127.0.0.1:8000/mcp")
    ns = ap.parse_args()
    d = BASE / ns.pack
    tokens = {a["id"]: a["token"] for a in yaml.safe_load((d / "agents.yaml").read_text())["agents"]}
    plays = yaml.safe_load((d / "plays.yaml").read_text())["plays"]
    waiting = []
    for p in plays:
        tag = {"ok": "permitido", "blocked": "bloqueo", "pending": "aprobacion"}[p["expect"]]
        job = asyncio.create_task(one(ns.url, tokens[p["agent"]], p, tag))
        if p["expect"] == "pending":
            waiting.append(job)  # no bloquea las demas jugadas
            await asyncio.sleep(0.5)
        else:
            await job
    if waiting:
        print(f"{Y}Esperando que una persona decida {len(waiting)} accion(es) en el panel...{X}", flush=True)
        await asyncio.gather(*waiting, return_exceptions=True)
    return 0


sys.exit(asyncio.run(main()))
