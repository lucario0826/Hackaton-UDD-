"""Policy v2: reglas declarativas con condiciones tipadas y semántica que falla cerrado.

Semántica (de PRÆTORE, policy semantics v2):
- Cada condición da True, False o UNKNOWN (campo ausente o de tipo incompatible).
- Una regla calza si ninguna condición es False y, además:
    allow                      -> ninguna es UNKNOWN
    deny / require_approval    -> UNKNOWN cuenta como calce (falla cerrado)
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from .canonical import canonical, sha256_hex

MAX_REGEX_LEN = 512
UNKNOWN = None  # tercer valor de verdad


class PolicyError(ValueError):
    """La policy no es válida: el servidor no debe arrancar con ella."""


def _is_number(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


class _Strict(BaseModel):
    """Una clave que el motor no conoce es un error de carga. Si se ignorara, un typo como `agent:` en vez de
    `agents:` dejaría una regla allow sin restricción de agente."""
    model_config = ConfigDict(extra="forbid")


class _ConditionModel(_Strict):
    field: str = Field(min_length=1)
    op: Literal["eq", "one_of", "prefix", "gt", "gte", "lt", "lte", "matches", "exists"]
    value: Any = None

    @model_validator(mode="after")
    def _valor_segun_operador(self) -> "_ConditionModel":
        if self.op == "matches":
            if not isinstance(self.value, str) or len(self.value) > MAX_REGEX_LEN:
                raise ValueError(f"matches necesita una regex de hasta {MAX_REGEX_LEN} caracteres")
            try:
                re.compile(self.value)
            except re.error as exc:
                raise ValueError(f"regex inválida: {exc}") from exc
        if self.op in ("gt", "gte", "lt", "lte") and not _is_number(self.value):
            raise ValueError(f"{self.op} necesita un número")
        if self.op == "one_of" and not isinstance(self.value, list):
            raise ValueError("one_of necesita una lista")
        if self.op == "prefix" and not isinstance(self.value, str):
            raise ValueError("prefix necesita un string")
        return self


class _RuleModel(_Strict):
    id: str = Field(min_length=1)
    action: str | list[str]
    effect: Literal["allow", "require_approval", "deny"]
    reason: str = ""  # frase para humanos que se muestra en el panel y al agente; opcional
    agents: list[str] | None = None
    params: list[_ConditionModel] = []

    @model_validator(mode="after")
    def _agents_solo_en_allow(self) -> "_RuleModel":
        if self.agents is not None and self.effect != "allow":
            raise ValueError(f"'agents' solo se admite en reglas allow. Una regla {self.effect} aplica a todos los "
                             "agentes; quita 'agents' para que el archivo diga lo que el motor hace")
        if self.agents == []:
            raise ValueError("'agents' vacío: quita la clave (aplica a todos) o lista al menos un agente")
        if not self.action:
            raise ValueError("falta 'action'")
        return self

    @property
    def actions(self) -> list[str]:
        return [self.action] if isinstance(self.action, str) else self.action


class _PolicyModel(_Strict):
    format_version: Literal[1]
    policy_id: str = ""
    version: int = 1
    actions: list[str] = Field(min_length=1)
    rules: list[_RuleModel] = []

    @model_validator(mode="after")
    def _coherencia(self) -> "_PolicyModel":
        for a in self.actions:
            if not a.isascii() or not a.isprintable() or a != a.strip() or " " in a:
                raise ValueError(f"acción inválida {a!r}: solo ASCII imprimible, sin espacios")
        seen: set[str] = set()
        for r in self.rules:
            if r.id in seen:
                raise ValueError(f"id de regla repetido: {r.id!r}")
            seen.add(r.id)
            for a in r.actions:
                if a not in self.actions:
                    raise ValueError(f"regla {r.id}: la acción {a!r} no está declarada en 'actions'")
        return self


def _explain(exc: ValidationError) -> str:
    out = []
    for e in exc.errors():
        where = ".".join(str(x) for x in e["loc"]) or "policy"
        if e["type"] == "extra_forbidden":
            out.append(f"{where}: clave desconocida. Revisa si es un error de tipeo; el motor no ignora claves")
        else:
            out.append(f"{where}: {e['msg']}")
    return "; ".join(out)


@dataclass(frozen=True)
class Condition:
    field: str
    op: str
    value: Any = None
    regex: re.Pattern[str] | None = None

    def eval(self, args: dict[str, Any]) -> bool | None:
        if self.op == "exists":
            return self.field in args
        if self.field not in args:
            return UNKNOWN
        v = args[self.field]
        if self.op == "eq":
            if _is_number(v) and _is_number(self.value):
                return v == self.value
            return v == self.value if type(v) is type(self.value) else UNKNOWN
        if self.op == "one_of":
            return v in self.value
        if self.op == "prefix":
            return v.startswith(self.value) if isinstance(v, str) else UNKNOWN
        if self.op in ("gt", "gte", "lt", "lte"):
            if not _is_number(v):
                return UNKNOWN
            return {"gt": v > self.value, "gte": v >= self.value, "lt": v < self.value, "lte": v <= self.value}[self.op]
        if self.op == "matches":
            return bool(self.regex.search(v)) if isinstance(v, str) and self.regex else UNKNOWN
        raise PolicyError(f"operador desconocido {self.op!r}")  # no debería pasar: se valida al cargar

    def describe(self) -> str:
        return f"{self.field} {self.op}" + ("" if self.op == "exists" else f" {self.value}")


@dataclass(frozen=True)
class Rule:
    id: str
    actions: frozenset[str]
    effect: str
    agents: frozenset[str] = frozenset()
    conditions: tuple[Condition, ...] = ()
    reason: str = ""

    def matches(self, agent_id: str, args: dict[str, Any]) -> tuple[bool, list[str]]:
        """Devuelve (calza, condiciones desconocidas). `agents` solo restringe reglas allow."""
        if self.effect == "allow" and self.agents and agent_id not in self.agents:
            return False, []
        unknown: list[str] = []
        for c in self.conditions:
            r = c.eval(args)
            if r is False:
                return False, []
            if r is UNKNOWN:
                unknown.append(c.describe())
        if unknown and self.effect == "allow":
            return False, []
        return True, unknown

    def describe(self) -> str:
        return ", ".join(c.describe() for c in self.conditions) or "sin condiciones"


@dataclass
class Policy:
    policy_id: str
    version: int
    actions: frozenset[str]
    rules: tuple[Rule, ...]
    digest: str = field(default="")

    @classmethod
    def load(cls, path: str | Path) -> "Policy":
        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        return cls.from_dict(raw)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "Policy":
        try:
            m = _PolicyModel.model_validate(raw)
        except ValidationError as exc:
            raise PolicyError(f"policy inválida: {_explain(exc)}") from exc
        rules = tuple(
            Rule(r.id, frozenset(r.actions), r.effect, frozenset(r.agents or ()),
                 tuple(Condition(c.field, c.op, c.value, re.compile(c.value) if c.op == "matches" else None)
                       for c in r.params), r.reason)
            for r in m.rules)
        p = cls(m.policy_id, m.version, frozenset(m.actions), rules)
        p.digest = sha256_hex(canonical(raw))
        return p

    @property
    def agent_ids(self) -> frozenset[str]:
        """Agentes que la policy nombra: deben existir en agents.yaml."""
        return frozenset(a for r in self.rules for a in r.agents)

    def rules_for(self, action: str) -> list[Rule]:
        return [r for r in self.rules if action in r.actions]

    def tools_for(self, agent_id: str) -> list[str]:
        """Tools que el agente podría usar: las que tienen alguna regla allow que lo incluye."""
        out = []
        for a in sorted(self.actions):
            if any(r.effect == "allow" and (not r.agents or agent_id in r.agents) for r in self.rules_for(a)):
                out.append(a)
        return out
