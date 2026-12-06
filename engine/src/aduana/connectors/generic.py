"""Conectores DECLARATIVOS (policies/**/connectors.yaml): el cliente conecta sus herramientas sin escribir codigo.

- simulated : datos de ejemplo definidos en el YAML (demos y pruebas sin credenciales).
- mcp_proxy : cualquier servidor MCP existente. Solo se exponen las tools de `allow`, con su definicion congelada
              (hash) en catalog/<nombre>.lock.json; si el proveedor la cambia, se bloquea (tool poisoning).
- http      : API REST sencilla (GET/POST) con la llave en la boveda; los parametros de ruta se escapan.
Los costos, TTL de cache, `untrusted` y `free_text` se declaran por herramienta, igual que en los conectores nativos.
"""
from __future__ import annotations

import asyncio
import contextlib
import json
import os
import re
import time
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx
import yaml

from .base import ToolSpec
from .croma import _root_cause, definition_hash, explain_http_error, result_text

CATALOG_DIR = Path(__file__).resolve().parents[3] / "catalog"
PIN_TTL_S = 600
_TOOL_KEYS = {"name", "description", "schema", "cost", "ttl", "untrusted", "free_text", "max_output", "defaults",
              "key", "responses", "response", "method", "path", "mock"}


class ConnectorConfigError(ValueError):
    pass


def _spec(connector: str, t: dict[str, Any], simulated: bool, schema: dict | None = None, description: str | None = None) -> ToolSpec:
    return ToolSpec(f"{connector}.{t['name']}", description or t.get("description", t["name"]),
                    schema or t.get("schema") or {"type": "object", "properties": {}}, cost=int(t.get("cost", 0)),
                    ttl=int(t.get("ttl", 0)), untrusted=bool(t.get("untrusted", False)),
                    free_text=tuple(t.get("free_text", ())), max_output=int(t.get("max_output", 20000)),
                    simulated=simulated, defaults=dict(t.get("defaults", {})))


def _fill(obj: Any, args: dict[str, Any]) -> Any:
    """Sustituye {{campo}} en cualquier texto del objeto por el argumento correspondiente."""
    if isinstance(obj, str):
        return re.sub(r"\{\{(\w+)\}\}", lambda m: str(args.get(m.group(1), "")), obj)
    if isinstance(obj, dict):
        return {k: _fill(v, args) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_fill(v, args) for v in obj]
    return obj


def _as_text(obj: Any) -> str:
    return obj if isinstance(obj, str) else json.dumps(obj, ensure_ascii=False)


class SimulatedConnector:
    def __init__(self, cfg: dict[str, Any]):
        self.name = cfg["name"]
        self._defs = {t["name"]: t for t in cfg["tools"]}
        self.tools = [_spec(self.name, t, simulated=True) for t in cfg["tools"]]

    async def call(self, tool: str, args: dict[str, Any], secret: str | None) -> str:
        t = self._defs[tool]
        responses = t.get("responses") or {}
        hit = responses.get(str(args.get(t.get("key", ""), "")))
        body = hit if hit is not None else t.get("response", {"ok": True, "simulated": True})
        return _as_text(_fill(body, args))


class HttpConnector:
    def __init__(self, cfg: dict[str, Any], offline: bool):
        self.name, self.offline = cfg["name"], offline
        self.base = cfg["base_url"].rstrip("/")
        self.header = cfg.get("header", "Authorization: Bearer {secret}")
        self._defs = {t["name"]: t for t in cfg["tools"]}
        sim = offline or not os.getenv(cfg.get("secret_env", ""))
        self.tools = [_spec(self.name, t, simulated=sim) for t in cfg["tools"]]

    async def call(self, tool: str, args: dict[str, Any], secret: str | None) -> str:
        t = self._defs[tool]
        if self.offline or not secret:
            return _as_text(_fill(t.get("mock", {"ok": True, "simulated": True}), args))
        path = t.get("path", "/")
        used = set(re.findall(r"\{(\w+)\}", path))
        for k in used:  # el valor no puede escapar de su segmento de ruta
            path = path.replace("{" + k + "}", quote(str(args.get(k, "")), safe=""))
        rest = {k: v for k, v in args.items() if k not in used}
        hname, _, hval = self.header.partition(":")
        headers = {hname.strip(): hval.strip().replace("{secret}", secret)}
        method = t.get("method", "GET").upper()
        async with httpx.AsyncClient(timeout=30, follow_redirects=False) as c:
            r = await c.request(method, self.base + path, headers=headers,
                                params=rest if method == "GET" else None, json=rest if method != "GET" else None)
        r.raise_for_status()
        return r.text


class McpProxyConnector:
    def __init__(self, cfg: dict[str, Any], offline: bool):
        self.name, self.offline = cfg["name"], offline
        self.url, self.mock = cfg["url"], cfg.get("mock", {"simulated": True})
        self.lock_path = CATALOG_DIR / f"{self.name}.lock.json"
        self._over = {t["name"]: t for t in cfg["tools"]}
        self._pinned_at: float | None = None  # None = nunca verificado
        self.tools: list[ToolSpec] = []
        lock = self.lock()["tools"] if self.lock_path.exists() else {}
        for name, t in self._over.items():
            d = lock.get(name)
            if d is None and t.get("schema") is None:
                raise ConnectorConfigError(f"{self.name}.{name}: falta en {self.lock_path.name} y no declara schema. "
                                           f"Ejecuta scripts/sync_connector_catalog.py {self.name}")
            self.tools.append(_spec(self.name, t, simulated=offline or not os.getenv(cfg.get("secret_env", "")), schema=(d or {}).get("inputSchema"),
                                    description=((d or {}).get("description") or "")[:400] or None))

    def lock(self) -> dict[str, Any]:
        return json.loads(self.lock_path.read_text(encoding="utf-8"))

    @contextlib.asynccontextmanager
    async def _session(self, secret: str):
        from mcp import ClientSession
        from mcp.client.streamable_http import streamablehttp_client
        async with streamablehttp_client(self.url, headers={"Authorization": f"Bearer {secret}"}) as (r, w, _):
            async with ClientSession(r, w) as session:
                await session.initialize()
                yield session

    async def _verify_pins(self, session: Any) -> None:
        if not self.lock_path.exists():
            return
        if self._pinned_at is not None and time.monotonic() - self._pinned_at < PIN_TTL_S:
            return
        lock = self.lock()["tools"]
        live = {t.name: t for t in (await session.list_tools()).tools}
        for name in self._over:
            t = live.get(name)
            if t is None or name not in lock or definition_hash(name, t.description or "", t.inputSchema or {}) != lock[name]["sha256"]:
                raise RuntimeError(f"{self.name}: la definicion de '{name}' cambio respecto al catalogo congelado "
                                   f"(posible tool poisoning). Revisar y ejecutar scripts/sync_connector_catalog.py {self.name}")
        self._pinned_at = time.monotonic()

    async def call(self, tool: str, args: dict[str, Any], secret: str | None) -> str:
        if self.offline or not secret:
            return _as_text(_fill(self._over[tool].get("mock", self.mock), args))
        for attempt in (0, 1):
            try:
                async with self._session(secret) as session:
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
                raise RuntimeError(explain_http_error(msg).replace("Croma", self.name)) from None
        text = result_text(res)
        if res.isError:
            raise RuntimeError(f"{self.name} devolvio error: {text[:300]}")
        return text


def load_config(path: Path) -> dict[str, Any]:
    """Lee y VALIDA connectors.yaml: un error impide arrancar (fallo cerrado)."""
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    seen: set[str] = set()
    for c in data.get("connectors", []):
        name = c.get("name", "")
        if not re.fullmatch(r"[a-z][a-z0-9]*", name or ""):
            raise ConnectorConfigError(f"Nombre de conector invalido: {name!r} (minusculas y digitos)")
        if name in seen:
            raise ConnectorConfigError(f"Conector duplicado: {name}")
        seen.add(name)
        if c.get("type") not in ("simulated", "mcp_proxy", "http"):
            raise ConnectorConfigError(f"{name}: tipo invalido {c.get('type')!r}")
        if c["type"] == "mcp_proxy" and not c.get("url"):
            raise ConnectorConfigError(f"{name}: mcp_proxy requiere url")
        if c["type"] == "http" and not c.get("base_url"):
            raise ConnectorConfigError(f"{name}: http requiere base_url")
        if not c.get("tools"):
            raise ConnectorConfigError(f"{name}: sin tools")
        for t in c["tools"]:
            if not re.fullmatch(r"[a-zA-Z][\w-]*", t.get("name", "")) or "__" in t["name"]:
                raise ConnectorConfigError(f"{name}: nombre de tool invalido {t.get('name')!r}")
            extra = set(t) - _TOOL_KEYS
            if extra:
                raise ConnectorConfigError(f"{name}.{t['name']}: claves desconocidas {sorted(extra)}")
    return data


def build_from_config(path: Path, offline: bool) -> tuple[list[Any], dict[str, str], list[str]]:
    """Devuelve (conectores, {conector: variable_de_entorno_con_su_llave}, nativos_a_incluir)."""
    data = load_config(path)
    conns, secrets_env = [], {}
    for c in data.get("connectors", []):
        conns.append({"simulated": lambda: SimulatedConnector(c), "mcp_proxy": lambda: McpProxyConnector(c, offline),
                      "http": lambda: HttpConnector(c, offline)}[c["type"]]())
        if c.get("secret_env"):
            secrets_env[c["name"]] = c["secret_env"]
    return conns, secrets_env, list(data.get("builtin", []))


def env_secret(name: str) -> str | None:
    return os.getenv(name)
