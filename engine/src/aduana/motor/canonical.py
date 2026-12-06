"""Forma canónica, normalización y hashes: la base de todo lo que el motor compara o firma."""
from __future__ import annotations

import hashlib
import json
import unicodedata
from typing import Any

_MINT = object()  # solo este módulo puede construir NormalizedArgs


class KeyCollision(ValueError):
    """Dos llaves distintas quedan iguales al normalizar: no se puede saber cuál valor quiso enviar el agente."""


class NormalizedArgs(dict):
    """Argumentos que ya pasaron por `normalize_args`. Es lo único que el pipeline evalúa, guarda y ejecuta.

    Existe como tipo para que evaluar una versión de los argumentos y ejecutar otra no sea expresable.
    """

    def __init__(self, data: dict[str, Any], _mint: object = None):
        if _mint is not _MINT:
            raise TypeError("NormalizedArgs solo se obtiene con normalize_args(crudo) u omitted(motivo): "
                            "así lo que se evalúa es exactamente lo que se ejecuta.")
        super().__init__(data)


def canonical(obj: Any) -> str:
    """JSON determinista: mismas entradas, mismos bytes, mismo hash."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def normalize_str(s: str) -> str:
    """I5: NFKC y sin caracteres de formato (Cf), repetido hasta el punto fijo.

    Quitar un Cf puede dejar juntos dos caracteres que NFKC vuelve a componer, así que una sola pasada
    no es idempotente; el punto fijo sí, y por eso normalizar lo ya normalizado no cambia nada.
    """
    while True:
        out = "".join(ch for ch in unicodedata.normalize("NFKC", s) if unicodedata.category(ch) != "Cf")
        if out == s:
            return out
        s = out


def _normalize(value: Any) -> Any:
    if isinstance(value, str):
        return normalize_str(value)
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            nk = normalize_str(str(k))
            if nk in out:
                raise KeyCollision(nk)
            out[nk] = _normalize(v)
        return out
    if isinstance(value, list):
        return [_normalize(v) for v in value]
    return value


def normalize_args(raw: dict[str, Any]) -> NormalizedArgs:
    """Normaliza strings y llaves en todos los niveles. Lanza KeyCollision si dos llaves colapsan en una."""
    return NormalizedArgs(_normalize(raw), _MINT)


def omitted(motivo: str, **datos: Any) -> NormalizedArgs:
    """Marcador para argumentos que no se evaluaron y por eso no se guardan (demasiado grandes, ambiguos)."""
    return NormalizedArgs({"_omitido": motivo, **datos}, _MINT)
