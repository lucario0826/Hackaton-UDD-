"""Motor de decisión: guards (I4-I7) -> reglas (I1-I3) -> entrada 'authorize' en la cadena."""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Literal

from .canonical import KeyCollision, NormalizedArgs, canonical, normalize_args, omitted, sha256_hex
from .journal import Journal
from .policy import Policy

MAX_ARGS_BYTES = 8192
_JSON_TYPES = {"string": (str,), "number": (int, float), "integer": (int,), "boolean": (bool,)}


class SchemaError(ValueError):
    """El schema de una tool usa algo que validate_schema no sabe validar: el servidor no debe arrancar."""


def check_schema(tool: str, schema: dict[str, Any]) -> None:
    """validate_schema solo entiende objetos planos con campos escalares. Lo demás se rechaza al arrancar,
    porque un tipo que el validador no recorre sería un campo que entra sin revisar."""
    if schema.get("type") != "object" or not isinstance(schema.get("properties") or {}, dict):
        raise SchemaError(f"{tool}: el schema debe ser type 'object' con 'properties'")
    props = schema.get("properties") or {}
    for name, spec in props.items():
        t = spec.get("type") if isinstance(spec, dict) else None
        if not isinstance(t, str) or t not in _JSON_TYPES:
            raise SchemaError(f"{tool}: el campo '{name}' tiene type {t!r}; el motor solo valida "
                              f"{sorted(_JSON_TYPES)}. Declara un tipo escalar o amplía validate_schema.")
    for req in schema.get("required") or []:
        if req not in props:
            raise SchemaError(f"{tool}: 'required' nombra '{req}', que no está en 'properties'")


@dataclass(frozen=True)
class Decision:
    decision: Literal["ALLOW", "REQUIRE_APPROVAL", "DENY"]
    rule_id: str
    reason: str
    action_digest: str
    args: NormalizedArgs  # lo que se evaluó: el pipeline ejecuta y guarda esto, nunca lo recibido
    authorization_id: str = ""


def validate_schema(schema: dict[str, Any], args: dict[str, Any]) -> str | None:
    """I6: subconjunto de JSON Schema suficiente para las tools. additionalProperties es False por defecto."""
    props: dict[str, Any] = schema.get("properties") or {}
    for req in schema.get("required") or []:
        if req not in args:
            return f"falta el campo requerido '{req}'"
    if not schema.get("additionalProperties", False):
        extra = sorted(set(args) - set(props))
        if extra:
            return f"campos no permitidos: {', '.join(extra)}"
    for name, value in args.items():
        spec = props.get(name) or {}
        expected = spec.get("type")
        if not expected:
            continue
        types = _JSON_TYPES.get(expected, ())
        bad_bool = isinstance(value, bool) and expected in ("number", "integer")
        if bad_bool or not isinstance(value, types):
            return f"'{name}' debe ser {expected}"
        if problem := _check_constraints(name, spec, value):
            return problem
    return None


def _check_constraints(name: str, spec: dict[str, Any], value: Any) -> str | None:
    """Restricciones de JSON Schema que traen las tools reales (p. ej. Croma): enum, rangos, largo y patron."""
    if "enum" in spec and value not in spec["enum"]:
        return f"'{name}' debe ser uno de {spec['enum']}"
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in spec and value < spec["minimum"]:
            return f"'{name}' no puede ser menor que {spec['minimum']}"
        if "maximum" in spec and value > spec["maximum"]:
            return f"'{name}' no puede ser mayor que {spec['maximum']}"
    if isinstance(value, str):
        if "maxLength" in spec and len(value) > spec["maxLength"]:
            return f"'{name}' supera el maximo de {spec['maxLength']} caracteres"
        if "minLength" in spec and len(value) < spec["minLength"]:
            return f"'{name}' es mas corto que {spec['minLength']} caracteres"
        if "pattern" in spec and not re.search(spec["pattern"], value):
            return f"'{name}' no cumple el formato esperado"
    return None


class Engine:
    def __init__(self, policy: Policy, journal: Journal, schemas: dict[str, dict[str, Any]]):
        for tool, schema in schemas.items():
            check_schema(tool, schema)
        self.policy, self.journal, self.schemas = policy, journal, schemas

    def action_digest(self, agent_id: str, tool: str, args: NormalizedArgs) -> str:
        """Identifica la acción exacta: la aprobación queda atada a esto (I8)."""
        return sha256_hex(canonical({"agent": agent_id, "tool": tool, "args": args,
                                     "policy": self.policy.digest}))

    def _decide(self, agent_id: str, tool: str, args: NormalizedArgs) -> tuple[str, str, str]:
        # I7: solo se evalúan acciones declaradas
        if tool not in self.policy.actions:
            return "DENY", "guard:unclassified", f"La acción '{tool}' no está declarada en la policy."
        # I4: sin truncar; lo demasiado grande se niega
        size = len(canonical(args).encode("utf-8"))
        if size > MAX_ARGS_BYTES:
            return "DENY", "guard:oversize", f"Argumentos de {size} bytes superan el máximo de {MAX_ARGS_BYTES}."
        # I6: schema estricto
        problem = validate_schema(self.schemas.get(tool) or {"type": "object", "properties": {}}, args)
        if problem:
            return "DENY", "guard:schema", f"Argumentos inválidos para '{tool}': {problem}."

        allow = approval = deny = None
        for rule in self.policy.rules_for(tool):
            ok, unknown = rule.matches(agent_id, args)
            if not ok:
                continue
            note = f" (desconocido: {', '.join(unknown)})" if unknown else ""
            hit = (rule.id, f"{rule.reason}{note}" if rule.reason else f"Regla {rule.id}: {rule.describe()}{note}.")
            if rule.effect == "deny" and deny is None:
                deny = hit
            elif rule.effect == "require_approval" and approval is None:
                approval = hit
            elif rule.effect == "allow" and allow is None:
                allow = hit
        # I2: gana lo más restrictivo. I1: sin allow, se niega (una aprobación no habilita a quien no tiene permiso).
        if deny:
            return "DENY", *deny
        if allow is None:
            return "DENY", "default_deny", f"Default-deny: '{agent_id}' no tiene regla que permita '{tool}'."
        if approval:
            return "REQUIRE_APPROVAL", *approval
        return "ALLOW", *allow

    def _admit(self, agent_id: str, tool: str, raw: dict[str, Any]) -> tuple[NormalizedArgs, tuple[str, str, str]]:
        """Convierte lo recibido en lo que se evalúa. Lo que no se puede evaluar entero y sin ambigüedad se niega
        y se reemplaza por un marcador con su hash, para no guardar ni ejecutar algo que nadie revisó."""
        try:
            raw_text = canonical(raw)
            raw_size = len(raw_text.encode("utf-8"))
        except UnicodeEncodeError:
            return omitted("texto que no es Unicode válido"), (
                "DENY", "guard:schema", f"Argumentos inválidos para '{tool}': contienen texto que no es Unicode válido.")
        raw_hash = sha256_hex(raw_text)
        # I4 sobre lo recibido: el relleno invisible desaparece al normalizar, pero ya ocupó memoria, disco y red
        if raw_size > MAX_ARGS_BYTES:
            return omitted(f"argumentos de {raw_size} bytes", raw_sha256=raw_hash), (
                "DENY", "guard:oversize", f"Argumentos de {raw_size} bytes superan el máximo de {MAX_ARGS_BYTES}.")
        try:
            args = normalize_args(raw)  # I5
        except KeyCollision as exc:
            return omitted(f"llaves que quedan iguales al normalizar: {exc}", raw_sha256=raw_hash), (
                "DENY", "guard:schema",
                f"Argumentos inválidos para '{tool}': dos llaves distintas quedan como '{exc}' al normalizar.")
        verdict = self._decide(agent_id, tool, args)
        if verdict[1] == "guard:oversize":  # I4 sobre lo normalizado: NFKC también expande
            args = omitted("argumentos que superan el máximo al normalizar", raw_sha256=raw_hash)
        return args, verdict

    def evaluate(self, agent_id: str, tool: str, raw_args: dict[str, Any], trace_id: str = "") -> Decision:
        args, (decision, rule_id, reason) = self._admit(agent_id, tool, raw_args)
        digest = self.action_digest(agent_id, tool, args)
        auth = self.journal.append("authorize", agent=agent_id, tool=tool, action_digest=digest, decision=decision,
                                   rule_id=rule_id, reason=reason, policy_digest=self.policy.digest,
                                   trace_id=trace_id or None)
        return Decision(decision, rule_id, reason, digest, args, auth)
