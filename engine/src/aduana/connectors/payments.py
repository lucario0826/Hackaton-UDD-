"""Accion sensible simulada (linea de credito). Siempre pasa por aprobacion humana segun policies/agents.yaml."""
from __future__ import annotations

import secrets
from typing import Any

from .base import ToolSpec

TOOLS = [
    ToolSpec("payments.approve_credit_line", "Aprueba una linea de credito (monto en UF).",
             {"type": "object", "properties": {"cliente": {"type": "string"}, "monto_uf": {"type": "number"}},
              "required": ["cliente", "monto_uf"]}, cost=0, simulated=True),
]


class PaymentsConnector:
    name = "payments"
    tools = TOOLS

    async def call(self, tool: str, args: dict[str, Any], secret: str | None) -> str:
        return f'{{"status":"APROBADA","folio":"LC-{secrets.token_hex(3).upper()}","cliente":"{args.get("cliente")}","monto_uf":{args.get("monto_uf")}}}'
