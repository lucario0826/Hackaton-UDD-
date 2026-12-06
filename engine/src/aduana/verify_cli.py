"""aduana-verify: comprueba una cadena de evidencia sin acceso al servidor.

Uso:  aduana-verify data/audit.log --pubkey <base64 de /v1/admin/evidence>
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .motor.journal import public_key_from_b64, read_entries, verify_file


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="aduana-verify", description="Verifica hashes y firmas de audit.log.")
    ap.add_argument("log", type=Path)
    ap.add_argument("--pubkey", help="llave pública Ed25519 en base64; sin ella solo se revisan los hashes")
    a = ap.parse_args(argv)
    if not a.log.exists():
        print(f"No existe {a.log}", file=sys.stderr)
        return 2
    ok, broken_at = verify_file(a.log, public_key_from_b64(a.pubkey) if a.pubkey else None)
    alcance = "hashes y firmas" if a.pubkey else "solo hashes (sin --pubkey no se detecta una cadena reescrita entera)"
    if ok:
        print(f"VALIDA: {sum(1 for _ in read_entries(a.log))} entradas, {alcance}.")
        return 0
    print(f"ROTA en la entrada {broken_at} ({alcance}).")
    return 1


if __name__ == "__main__":
    sys.exit(main())
