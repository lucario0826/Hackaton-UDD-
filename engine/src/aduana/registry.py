"""Registro de agentes: tokens propios de la aduana (el agente nunca ve llaves de terceros)."""
from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError


class RegistryError(ValueError):
    """agents.yaml no es válido: el servidor no debe arrancar con él."""


class _AgentModel(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str = Field(min_length=1)
    name: str
    token: str = Field(min_length=1)
    budget: int = Field(ge=0)


class _FileModel(BaseModel):
    model_config = ConfigDict(extra="forbid")
    agents: list[_AgentModel] = Field(min_length=1)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


@dataclass(frozen=True)
class Agent:
    id: str
    name: str
    token_hash: str
    budget: int


class Registry:
    def __init__(self, agents_file: Path):
        try:
            data = _FileModel.model_validate(yaml.safe_load(agents_file.read_text(encoding="utf-8")))
        except ValidationError as exc:
            detalle = "; ".join(f"{'.'.join(str(x) for x in e['loc'])}: {e['msg']}" for e in exc.errors())
            raise RegistryError(f"{agents_file.name} inválido: {detalle}. Este archivo solo lleva id, name, token y "
                                "budget; los permisos van en policy.yaml.") from exc
        self.agents: dict[str, Agent] = {}
        tokens: set[str] = set()
        for a in data.agents:
            h = hash_token(a.token)
            if a.id in self.agents or h in tokens:
                raise RegistryError(f"{agents_file.name}: id o token repetido en el agente {a.id!r}; "
                                    "con dos iguales no se sabría quién llama.")
            tokens.add(h)
            self.agents[a.id] = Agent(a.id, a.name, h, a.budget)

    def authenticate(self, token: str | None) -> Agent | None:
        if not token:
            return None
        h = hash_token(token)
        for agent in self.agents.values():
            if hmac.compare_digest(agent.token_hash, h):
                return agent
        return None
