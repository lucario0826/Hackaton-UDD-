"""Acciones que el agente ejecuta por su cuenta (herramientas propias de Claude Code): la Aduana solo las AUTORIZA.

Llegan por POST /v1/authorize desde el hook PreToolUse (engine/hooks/aduana_pretooluse.py). Nunca se ejecutan aqui:
no aparecen en el gateway MCP y /v1/execute las rechaza. Misma policy, mismo motor y misma cadena de evidencia.
"""
from __future__ import annotations

import os
from typing import Any

from .base import ToolSpec


class NotCanonical(ValueError):
    """El argumento no se puede llevar a la forma unica sobre la que se evaluan las reglas."""


def canonical_path(args: dict[str, Any]) -> dict[str, Any]:
    """fs.write.path -> ruta absoluta y resuelta, ANTES de evaluar: `..`, `~` y los symlinks no esquivan una regla.

    Una ruta relativa se rechaza: solo quien la escribe (el hook, que conoce el cwd del agente) sabe contra que
    directorio resolverla. Lo que devuelve esta funcion es lo que se evalua, se guarda y se muestra.
    """
    path = args.get("path")
    if not isinstance(path, str):
        return args  # el schema lo niega con su propio motivo
    path = os.path.expanduser(path)
    if not os.path.isabs(path):
        raise NotCanonical("'path' debe ser una ruta absoluta (el hook la resuelve contra el cwd del agente)")
    return {**args, "path": os.path.realpath(path)}


TOOLS = [
    ToolSpec("shell.exec", "Comando de shell que el agente quiere ejecutar en su maquina.",
             {"type": "object", "properties": {"command": {"type": "string"}, "cwd": {"type": "string"}},
              "required": ["command"]}, authorize_only=True),
    ToolSpec("fs.write", "Archivo que el agente quiere crear o modificar en su maquina.",
             {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]},
             authorize_only=True, canonicalize=canonical_path),
    ToolSpec("web.fetch", "URL que el agente quiere leer con su propio cliente web.",
             {"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]}, authorize_only=True),
]


class LocalConnector:
    name = "local"
    tools = TOOLS

    async def call(self, tool: str, args: dict[str, Any], secret: str | None) -> str:
        raise RuntimeError(f"'{tool}' es solo-autorizar: la ejecuta el agente, la Aduana no tiene nada que llamar.")
