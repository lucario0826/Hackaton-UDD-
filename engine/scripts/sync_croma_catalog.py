"""Congela (lock) las definiciones REALES de las tools de Croma que la aduana permite.

  uv run python scripts/sync_croma_catalog.py            # reescribe catalog/croma.lock.json
  uv run python scripts/sync_croma_catalog.py --check    # solo compara con lo que Croma publica hoy (no escribe)

Solo se congela un subconjunto (ALLOWED): de las ~490 tools de Croma el agente ve unas pocas.
El hash permite detectar si Croma cambia una definicion (tool poisoning): la aduana bloquea si no coincide.
No gasta creditos (solo tools/list).
"""
import argparse
import asyncio
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from aduana import config  # noqa: F401,E402
from aduana.connectors.croma import LOCK_PATH, ALLOWED, definition_hash, open_session  # noqa: E402


async def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ns = ap.parse_args()
    key = os.getenv("CROMA_API_KEY")
    if not key:
        print("Falta CROMA_API_KEY en engine/.env")
        return 2
    async with await open_session(key) as s:
        live = {t.name: t for t in (await s.list_tools()).tools}
    missing = [n for n in ALLOWED if n not in live]
    if missing:
        print("No existen en Croma:", missing)
        return 1
    tools = {}
    for n in ALLOWED:
        t = live[n]
        ann = t.annotations.model_dump(exclude_none=True) if t.annotations else {}
        tools[n] = {"description": t.description or "", "inputSchema": t.inputSchema or {}, "annotations": ann,
                    "sha256": definition_hash(n, t.description or "", t.inputSchema or {})}
    out = {"source": os.getenv("CROMA_MCP_URL", "https://api.croma.run/mcp"), "total_tools_in_croma": len(live), "tools": tools}
    if ns.check:
        old = json.loads(LOCK_PATH.read_text())["tools"] if LOCK_PATH.exists() else {}
        diff = [n for n in ALLOWED if old.get(n, {}).get("sha256") != tools[n]["sha256"]]
        print("Sin cambios." if not diff else f"CAMBIARON: {diff}")
        return 1 if diff else 0
    LOCK_PATH.parent.mkdir(parents=True, exist_ok=True)
    LOCK_PATH.write_text(json.dumps(out, indent=2, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8")
    print(f"{len(tools)} tools congeladas (de {len(live)} que ofrece Croma) -> {LOCK_PATH}")
    return 0


sys.exit(asyncio.run(main()))
