"""Boveda de credenciales: las llaves de terceros viven aqui y nunca llegan al agente."""
from __future__ import annotations

import os

SECRET_ENV = {"croma": "CROMA_API_KEY", "web": "FIRECRAWL_API_KEY"}


class Vault:
    def __init__(self, extra: dict[str, str] | None = None):
        # extra: llaves de conectores declarados en connectors.yaml ({conector: VARIABLE_DE_ENTORNO})
        self.env = {**SECRET_ENV, **(extra or {})}

    def get(self, connector: str) -> str | None:
        env = self.env.get(connector)
        return os.getenv(env) if env else None

    def scrub(self, text: str) -> str:
        """Defensa en profundidad: si una respuesta upstream contuviera una llave, se redacta."""
        for env in self.env.values():
            secret = os.getenv(env)
            if secret and len(secret) >= 8:
                text = text.replace(secret, "[REDACTADO:llave]")
        return text
