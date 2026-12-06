"""DLP: detecta y redacta secretos (llaves, JWT, URIs de BD, tarjetas) en argumentos, salidas y auditoria.

Portado de la idea de `src/lib/dlp.ts` (repo de Lucas). Heuristico: no reemplaza un DLP corporativo.
"""
from __future__ import annotations

import re
import unicodedata
from typing import Any

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("API_KEY", re.compile(r"\b(croma_live_[A-Za-z0-9]{10,}|fc-[A-Za-z0-9]{16,}|sk_(?:live|test)_[A-Za-z0-9]{10,}|sk-ant-[A-Za-z0-9_\-]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|aduana_[a-z0-9_]{6,})\b")),
    ("DB_URI", re.compile(r"(?i)\b(postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^:\s\"']+:[^@\s\"']+@[^\s\"']+")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("PRIVATE_KEY", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
]
CARD = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")


def _luhn(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d = d * 2 - 9 if d * 2 > 9 else d * 2
        total += d
        alt = not alt
    return total % 10 == 0


_INVISIBLE = re.compile("[\u200b\u200c\u200d\u2060\ufeff\u00ad]")


def normalize(text: str) -> str:
    """NFKC + sin caracteres invisibles: 'ｉｇｎｏｒｅ' y 'ig\u200bnore' se evaluan como 'ignore'."""
    return _INVISIBLE.sub("", unicodedata.normalize("NFKC", text))


_BRAND = re.compile(r"^(4\d{12,18}|5[1-5]\d{14}|2(?:2[2-9]|[3-6]\d|7[01])\d{12}|3[47]\d{13}|6(?:011|5\d\d)\d{12,15})$")


def _is_card(raw: str) -> bool:
    """Numero de tarjeta: Luhn valido Y (digitos agrupados con espacio/guion O prefijo de franquicia).
    Evita falsos positivos con ids largos (p. ej. resoluciones de la CMF) que pasan Luhn por azar."""
    digits = re.sub(r"\D", "", raw)
    if not (13 <= len(digits) <= 19 and _luhn(digits)):
        return False
    return bool(re.search(r"[ -]", raw.strip())) or bool(_BRAND.match(digits))


def find_secrets(text: str) -> list[str]:
    text = normalize(text)
    found = [label for label, pat in SECRET_PATTERNS if pat.search(text)]
    for m in CARD.finditer(text):
        if _is_card(m.group(0)):
            found.append("CARD_NUMBER")
            break
    return found


def redact(text: str, cards: bool = True) -> str:
    for label, pat in SECRET_PATTERNS:
        text = pat.sub(f"[REDACTED:{label}]", text)
    if not cards:
        return text

    def card(m: re.Match[str]) -> str:
        return "[REDACTED:CARD_NUMBER]" if _is_card(m.group(0)) else m.group(0)

    return CARD.sub(card, text)


def redact_obj(obj: Any) -> Any:
    if isinstance(obj, str):
        return redact(obj)
    if isinstance(obj, dict):
        return {k: redact_obj(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact_obj(v) for v in obj]
    return obj


def strings_in(obj: Any) -> list[str]:
    if isinstance(obj, str):
        return [obj]
    if isinstance(obj, dict):
        return [s for v in obj.values() for s in strings_in(v)]
    if isinstance(obj, list):
        return [s for v in obj for s in strings_in(v)]
    return []
