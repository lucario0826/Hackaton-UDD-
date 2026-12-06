"""Proxy MCP hacia Croma (datos oficiales de Chile). La llave vive en la boveda, nunca en el agente.

- Solo se exponen las tools de ALLOWED, con su definicion REAL congelada en catalog/croma.lock.json
  (generada por scripts/sync_croma_catalog.py). Croma ofrece ~490 tools; el agente ve unas pocas.
- Con llave, antes de la primera llamada se verifica que Croma no haya cambiado esas definiciones (pinning).
- Creditos: Croma NO informa creditos en la API (ni cuerpo, ni cabeceras). Los costos de abajo son ESTIMACIONES
  segun la documentacion del evento (10 por consulta en vivo); confirmar contra el dashboard de Croma.
"""
from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import os
import time
from pathlib import Path
from typing import Any

from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

from .base import ToolSpec

LOCK_PATH = Path(__file__).resolve().parents[3] / "catalog" / "croma.lock.json"

# Subconjunto de Chile que la aduana deja pasar (el resto de las ~490 tools queda fuera).
ALLOWED = (
    "cmf_sanctions_search", "cmf_sanction", "cmf_regulations_search",
    "leychile_norms_search", "pjud_supreme_court_rulings_search",
    "contraloria_cl_dictamenes_search", "sii_oficios_search",
)
COST_SEARCH, COST_FETCH = 1, 1  # observado en el dashboard de Croma: 3 llamadas = 3 creditos (~1 por llamada)
TTL = 86400
PIN_TTL_S = 600


def definition_hash(name: str, description: str, schema: dict) -> str:
    blob = json.dumps({"name": name, "description": description, "inputSchema": schema}, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(blob.encode()).hexdigest()


def load_lock() -> dict[str, Any]:
    if not LOCK_PATH.exists():
        raise FileNotFoundError(f"Falta {LOCK_PATH}. Ejecuta: uv run python scripts/sync_croma_catalog.py")
    return json.loads(LOCK_PATH.read_text(encoding="utf-8"))


def scalar_schema(schema: dict[str, Any]) -> dict[str, Any]:
    """El motor v2 solo valida campos escalares: un `anyOf [integer, null]` se expone como `integer` (opcional).
    La definicion real sigue congelada tal cual en el lock; esto es solo lo que se publica al agente."""
    out = json.loads(json.dumps(schema))
    for spec in out.get("properties", {}).values():
        if "type" not in spec and isinstance(spec.get("anyOf"), list):
            types = [o.get("type") for o in spec["anyOf"] if o.get("type") not in (None, "null")]
            spec.pop("anyOf")
            if types:
                spec["type"] = types[0]
    return out


def build_tools() -> list[ToolSpec]:
    tools = []
    for name in ALLOWED:
        d = load_lock()["tools"][name]
        props = d["inputSchema"].get("properties", {})
        is_search = name.endswith("_search")
        tools.append(ToolSpec(f"croma.{name}", d["description"].split(" Served by Croma")[0][:400], scalar_schema(d["inputSchema"]),
                              cost=COST_SEARCH if is_search else COST_FETCH, ttl=TTL,
                              free_text=("query",) if "query" in props else (),
                              defaults={"per_page": 3} if is_search and "per_page" in props else {}))
    return tools


def croma_url() -> str:
    return os.getenv("CROMA_MCP_URL", "https://api.croma.run/mcp")


def _root_cause(exc: BaseException) -> str:
    """El SDK envuelve errores HTTP en ExceptionGroup: se muestra la causa real."""
    while isinstance(exc, BaseExceptionGroup) and exc.exceptions:
        exc = exc.exceptions[0]
    return f"{type(exc).__name__}: {exc}"


def explain_http_error(msg: str) -> str:
    for code, text in (("402", "plan_limit_reached: se agotaron los creditos de Croma"),
                       ("429", "rate limit de Croma (revisar Retry-After)"),
                       ("401", "Croma rechazo la llave (401): revisar CROMA_API_KEY"),
                       ("403", "Croma nego el acceso (403): endpoint no habilitado para esta llave")):
        if code in msg:
            return f"Croma: {text}"
    return f"Croma: {msg}"


async def open_session(secret: str):
    """Context manager de sesion MCP autenticada contra Croma."""

    @contextlib.asynccontextmanager
    async def _cm():
        async with streamablehttp_client(croma_url(), headers={"Authorization": f"Bearer {secret}"}) as (r, w, _):
            async with ClientSession(r, w) as session:
                await session.initialize()
                yield session

    return _cm()


def result_text(res: Any) -> str:
    parts = [getattr(c, "text", None) or json.dumps(getattr(c, "model_dump", lambda: str(c))(), ensure_ascii=False)
             for c in res.content]
    return "\n".join(parts)


def _mock(tool: str, args: dict[str, Any]) -> str:
    """Respuesta simulada con la MISMA forma que la real (as_of, total, results[])."""
    item = {"id": "demo-0001", "title": f"Resultado simulado de {tool}", "summary": "Dato de demostracion (modo offline)."}
    if tool == "cmf_sanctions_search":
        item = {"id": "2024120012345", "title": "Resolucion exenta de sancion (simulada)", "entity": "Entidad Demo S.A.",
                "summary": "Multa por incumplimiento del deber de informacion."}
    elif tool == "leychile_norms_search":
        item = {"norm_id": "1187323", "title": "Ley 21.521 - Ley Fintec", "status": "vigente"}
    if not tool.endswith("_search"):
        return json.dumps({"as_of": "2026-12-05T00:00:00Z", **item}, ensure_ascii=False)
    return json.dumps({"as_of": "2026-12-05T00:00:00Z", "query": args.get("query", ""), "total": 1, "total_is_exact": True,
                       "page": 1, "per_page": args.get("per_page", 10), "total_pages": 1, "count": 1, "results": [item]},
                      ensure_ascii=False)


class CromaConnector:
    name = "croma"

    def __init__(self, offline: bool):
        self.offline = offline
        self.tools = build_tools()
        self._pinned_at: float | None = None  # None = nunca verificado; 0.0 se confundia con 'recien verificado' en una maquina recien encendida

    async def _verify_pins(self, session: ClientSession) -> None:
        """Si Croma cambio la definicion de una tool permitida, se bloquea (tool poisoning)."""
        if self._pinned_at is not None and time.monotonic() - self._pinned_at < PIN_TTL_S:
            return
        lock = load_lock()["tools"]
        live = {t.name: t for t in (await session.list_tools()).tools}
        for name in ALLOWED:
            t = live.get(name)
            if t is None or definition_hash(name, t.description or "", t.inputSchema or {}) != lock[name]["sha256"]:
                raise RuntimeError(f"Croma: la definicion de '{name}' cambio respecto al catalogo congelado "
                                   "(posible tool poisoning). Revisar y ejecutar scripts/sync_croma_catalog.py")
        self._pinned_at = time.monotonic()

    async def call(self, tool: str, args: dict[str, Any], secret: str | None) -> str:
        if self.offline or not secret:
            return _mock(tool, args)
        for attempt in (0, 1):  # un reintento acotado ante 429
            try:
                async with await open_session(secret) as session:
                    await self._verify_pins(session)
                    res = await session.call_tool(tool, args)
                break
            except BaseException as exc:  # noqa: BLE001
                if isinstance(exc, (KeyboardInterrupt, SystemExit)):
                    raise
                msg = _root_cause(exc)
                if "429" in msg and attempt == 0:
                    await asyncio.sleep(2)
                    continue
                if isinstance(exc, RuntimeError) and "definicion" in msg:
                    raise
                raise RuntimeError(explain_http_error(msg)) from None
        text = result_text(res)
        if res.isError:
            raise RuntimeError(f"Croma devolvio error: {text[:300]}")
        return text
