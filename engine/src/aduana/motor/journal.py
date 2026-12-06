"""Cadena de evidencia: JSONL append-only, cada entrada encadenada por hash a la anterior y firmada (I11).

entry_hash = sha256(prev_hash + JSON canónico de la entrada sin entry_hash ni sig)
sig        = Ed25519(entry_hash), en base64
Los argumentos no se guardan en claro: solo su digest.

El hash detecta que alguien cambió una entrada. La firma detecta que alguien reescribió la cadena entera:
recalcular los hashes es fácil, firmarlos sin la llave privada no.
"""
from __future__ import annotations

import base64
import json
import os
import threading
from pathlib import Path
from typing import Any, Iterator

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from ..schemas import now_iso
from .canonical import canonical, sha256_hex

GENESIS = "0" * 64


class JournalError(RuntimeError):
    """La cadena en disco no verifica: el servidor no debe seguir escribiendo sobre ella."""


def load_or_create_key(path: Path) -> Ed25519PrivateKey:
    """Lee la llave de firma o la crea con permisos 0600."""
    path = Path(path)
    if path.exists():
        key = serialization.load_pem_private_key(path.read_bytes(), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise JournalError(f"{path} no es una llave Ed25519.")
        return key
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(pem)
    return key


def public_key_b64(key: Ed25519PublicKey) -> str:
    return base64.b64encode(key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()


def public_key_from_b64(text: str) -> Ed25519PublicKey:
    return Ed25519PublicKey.from_public_bytes(base64.b64decode(text))


def entry_hash(entry: dict[str, Any]) -> str:
    body = {k: v for k, v in entry.items() if k not in ("entry_hash", "sig")}
    return sha256_hex(str(entry.get("prev_hash", "")) + canonical(body))


def read_entries(path: Path) -> Iterator[dict[str, Any]]:
    if not path.exists():
        return
    with path.open(encoding="utf-8") as f:
        for line in f:
            if line.strip():
                yield json.loads(line)


def verify_file(path: Path, public_key: Ed25519PublicKey | None) -> tuple[bool, int | None]:
    """(True, None) si la cadena está intacta; (False, seq) en la primera entrada que no cuadra.
    Con llave pública, además cada entrada debe traer una firma válida. Sirve sin acceso al servidor."""
    prev, expected_seq = GENESIS, 1
    try:
        for e in read_entries(Path(path)):
            seq = e.get("seq")
            if seq != expected_seq or e.get("prev_hash") != prev or entry_hash(e) != e.get("entry_hash"):
                return False, seq if isinstance(seq, int) else expected_seq
            if public_key is not None:
                try:
                    public_key.verify(base64.b64decode(e.get("sig") or ""), bytes.fromhex(e["entry_hash"]))
                except (InvalidSignature, ValueError):
                    return False, expected_seq
            prev, expected_seq = e["entry_hash"], expected_seq + 1
    except (json.JSONDecodeError, KeyError, TypeError, AttributeError):
        return False, expected_seq
    return True, None


class Journal:
    def __init__(self, path: str | Path, signing_key: str | Path | None = None):
        self.path = Path(path)
        self._lock = threading.Lock()
        self._key = load_or_create_key(Path(signing_key)) if signing_key else None
        ok, broken_at = self.verify()
        if not ok:
            raise JournalError(
                f"{self.path} no verifica en la entrada {broken_at}: fue modificado, viene de otro motor o se firmó "
                "con otra llave. No se sigue escribiendo sobre una cadena rota. Si es evidencia, consérvalo; "
                "para empezar una cadena nueva, mueve el archivo a otro lugar.")
        self._seq, self._last = 0, GENESIS
        self._requested: dict[str, str] = {}  # approval_id -> action_digest con que se pidió
        for e in self.entries():
            self._seq, self._last = int(e["seq"]), str(e["entry_hash"])
            self._index(e)

    def _index(self, entry: dict[str, Any]) -> None:
        if entry.get("event") == "approval_requested":
            self._requested[str(entry.get("approval_id"))] = str(entry.get("action_digest"))

    @property
    def public_key(self) -> str | None:
        """Llave pública en base64, para verificar la cadena fuera del servidor."""
        return public_key_b64(self._key.public_key()) if self._key else None

    def requested_digest(self, approval_id: str) -> str | None:
        """Digest de la acción tal como quedó en la cadena al pedirse la aprobación (I8)."""
        return self._requested.get(approval_id)

    def append(self, event: str, **fields: Any) -> str:
        with self._lock:
            entry = {"seq": self._seq + 1, "ts": now_iso(), "event": event,
                     **{k: v for k, v in fields.items() if v is not None}, "prev_hash": self._last}
            entry["entry_hash"] = entry_hash(entry)
            if self._key:
                entry["sig"] = base64.b64encode(self._key.sign(bytes.fromhex(entry["entry_hash"]))).decode()
            with self.path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")
            self._seq, self._last = entry["seq"], entry["entry_hash"]
            self._index(entry)
            return entry["entry_hash"]

    def reset(self) -> None:
        """Solo demo: empieza una cadena nueva (el archivo anterior se borra). La llave de firma se conserva."""
        with self._lock:
            self.path.write_text("", encoding="utf-8")
            self._seq, self._last, self._requested = 0, GENESIS, {}

    def entries(self) -> Iterator[dict[str, Any]]:
        return read_entries(self.path)

    def verify(self) -> tuple[bool, int | None]:
        return verify_file(self.path, self._key.public_key() if self._key else None)

    def __len__(self) -> int:
        return self._seq
