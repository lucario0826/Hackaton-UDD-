"""Congela las definiciones REALES de un conector `mcp_proxy` declarado en connectors.yaml.

  uv run python scripts/sync_connector_catalog.py <pack|-> <conector> [--check]

La llave se lee de la variable `secret_env` del conector. Escribe catalog/<conector>.lock.json. No ejecuta tools.
"""
import argparse
import asyncio
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from aduana import config  # noqa: F401,E402
from aduana.connectors import generic  # noqa: E402
from aduana.connectors.croma import definition_hash  # noqa: E402

import yaml  # noqa: E402


async def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("pack", help="nombre del perfil en policies/packs, o '-' para policies/")
    ap.add_argument("connector")
    ap.add_argument("--check", action="store_true")
    ns = ap.parse_args()
    base = Path(__file__).resolve().parents[1] / "policies"
    path = (base if ns.pack == "-" else base / "packs" / ns.pack) / "connectors.yaml"
    cfg = next((c for c in yaml.safe_load(path.read_text())["connectors"] if c["name"] == ns.connector and c["type"] == "mcp_proxy"), None)
    if cfg is None:
        print(f"No hay un conector mcp_proxy '{ns.connector}' en {path}")
        return 2
    key = os.getenv(cfg.get("secret_env", ""))
    if not key:
        print(f"Falta la variable {cfg.get('secret_env')} (llave del conector)")
        return 2
    conn = generic.McpProxyConnector.__new__(generic.McpProxyConnector)
    conn.url, conn.name = cfg["url"], cfg["name"]
    async with conn._session(key) as s:
        live = {t.name: t for t in (await s.list_tools()).tools}
    want = [t["name"] for t in cfg["tools"]]
    if [n for n in want if n not in live]:
        print("No existen en el servidor:", [n for n in want if n not in live])
        return 1
    tools = {n: {"description": live[n].description or "", "inputSchema": live[n].inputSchema or {},
                 "sha256": definition_hash(n, live[n].description or "", live[n].inputSchema or {})} for n in want}
    out = {"source": cfg["url"], "total_tools_in_server": len(live), "tools": tools}
    lock = generic.CATALOG_DIR / f"{ns.connector}.lock.json"
    if ns.check:
        old = json.loads(lock.read_text())["tools"] if lock.exists() else {}
        diff = [n for n in want if old.get(n, {}).get("sha256") != tools[n]["sha256"]]
        print("Sin cambios." if not diff else f"CAMBIARON: {diff}")
        return 1 if diff else 0
    lock.parent.mkdir(parents=True, exist_ok=True)
    lock.write_text(json.dumps(out, indent=2, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8")
    print(f"{len(tools)} tools congeladas (de {len(live)}) -> {lock}")
    return 0


sys.exit(asyncio.run(main()))
