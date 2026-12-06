from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol


@dataclass
class ToolSpec:
    id: str  # "<conector>.<tool>"
    description: str
    schema: dict[str, Any] = field(default_factory=lambda: {"type": "object", "properties": {}})
    cost: int = 0  # creditos por llamada real
    ttl: int = 0  # segundos de cache (0 = no cachea)
    untrusted: bool = False  # bloquea si la salida contiene prompt injection
    free_text: tuple[str, ...] = ()  # args de texto libre: Canopy recibe su hash, no el texto
    max_output: int = 20000  # caracteres maximos devueltos al agente

    @property
    def connector(self) -> str:
        return self.id.split(".", 1)[0]

    @property
    def mcp_name(self) -> str:
        return self.id.replace(".", "__")


class Connector(Protocol):
    name: str
    tools: list[ToolSpec]

    async def call(self, tool: str, args: dict[str, Any], secret: str | None) -> str: ...


def build_catalog(offline: bool) -> tuple[dict[str, ToolSpec], dict[str, Connector]]:
    from .croma import CromaConnector
    from .payments import PaymentsConnector
    from .web import WebConnector

    conns: dict[str, Connector] = {
        c.name: c for c in (CromaConnector(offline), WebConnector(offline), PaymentsConnector())
    }
    catalog = {t.id: t for c in conns.values() for t in c.tools}
    return catalog, conns
