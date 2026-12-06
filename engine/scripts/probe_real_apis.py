"""Sondea Croma REAL sin gastar creditos por defecto.

  uv run python scripts/probe_real_apis.py                      # solo lista las tools (tools/list)
  uv run python scripts/probe_real_apis.py --call NOMBRE '{"query":"banco"}'   # 1 llamada real (gasta creditos)

La llave se lee de engine/.env o del entorno y se redacta de cualquier salida.
"""
import argparse
import asyncio
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from aduana import config  # noqa: F401,E402  (carga engine/.env)
from aduana.connectors.croma import _root_cause, croma_url, explain_http_error, open_session, result_text  # noqa: E402


def redact(text: str, key: str) -> str:
    return text.replace(key, "[REDACTADO]") if key else text


async def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--call", nargs=2, metavar=("TOOL", "JSON_ARGS"))
    ns = ap.parse_args()
    key = os.getenv("CROMA_API_KEY", "")
    if not key:
        print("Falta CROMA_API_KEY: ponla en engine/.env (CROMA_API_KEY=...) o exportala en la terminal.")
        return 2
    print(f"URL: {croma_url()}  |  llave: presente ({len(key)} caracteres)")
    try:
        async with await open_session(key) as s:
            tools = await s.list_tools()
            print(f"\n== tools/list: {len(tools.tools)} herramientas")
            for t in tools.tools:
                props = list((t.inputSchema or {}).get("properties", {}))
                req = (t.inputSchema or {}).get("required", [])
                print(f"- {t.name}  args={props} requeridos={req}\n    {(t.description or '').strip()[:140]}")
            if ns.call:
                name, raw = ns.call
                print(f"\n== tools/call {name} {raw}  (GASTA CREDITOS)")
                res = await s.call_tool(name, json.loads(raw))
                print("isError:", res.isError)
                print(redact(result_text(res), key)[:3000])
    except BaseException as exc:  # noqa: BLE001
        print("ERROR:", redact(explain_http_error(_root_cause(exc)), key))
        return 1
    return 0


sys.exit(asyncio.run(main()))
