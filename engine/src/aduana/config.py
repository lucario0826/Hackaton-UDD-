from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

ENGINE_ROOT = Path(__file__).resolve().parents[2]

# Carga engine/.env (ignorado por git). Las variables ya exportadas en la terminal tienen prioridad.
load_dotenv(ENGINE_ROOT / ".env", override=False)


@dataclass
class Settings:
    data_dir: Path = field(default_factory=lambda: Path(os.getenv("ADUANA_DATA_DIR", ENGINE_ROOT / "data")))
    policy_dir: Path = field(default_factory=lambda: Path(os.getenv("ADUANA_POLICY_DIR", ENGINE_ROOT / "policies")))
    # Sin CROMA_API_KEY el motor corre con conectores simulados (demo/pruebas sin red).
    offline: bool = field(default_factory=lambda: not os.getenv("CROMA_API_KEY") or os.getenv("ADUANA_OFFLINE") == "1")
    demo: bool = field(default_factory=lambda: os.getenv("ADUANA_DEMO") == "1")  # habilita reset/alterar-log
    approval_ttl_s: float = field(default_factory=lambda: float(os.getenv("ADUANA_APPROVAL_TTL", "600")))
    approval_timeout_s: float = field(default_factory=lambda: float(os.getenv("ADUANA_APPROVAL_TIMEOUT", "120")))
    # /v1/admin/* SIEMPRE exige token: aprueba pagos y revoca agentes. Si no se define, se genera uno al arrancar.
    admin_token: str = field(default_factory=lambda: os.getenv("ADUANA_ADMIN_TOKEN") or secrets.token_urlsafe(18))
    admin_token_generated: bool = field(default_factory=lambda: not os.getenv("ADUANA_ADMIN_TOKEN"))

    def __post_init__(self) -> None:
        self.data_dir = Path(self.data_dir)
        self.policy_dir = Path(self.policy_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)

    @property
    def db_path(self) -> Path:
        return self.data_dir / "aduana.db"

    @property
    def audit_log(self) -> Path:
        return self.data_dir / "audit.log"
