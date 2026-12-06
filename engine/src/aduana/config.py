from __future__ import annotations

import os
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
    # Perfil de cliente: carpeta policies/packs/<pack> con agents.yaml + policy.yaml + connectors.yaml (+ plays.yaml).
    pack: str = field(default_factory=lambda: os.getenv("ADUANA_PACK", ""))
    demo: bool = field(default_factory=lambda: os.getenv("ADUANA_DEMO") == "1")  # habilita reset/alterar-log del panel
    approval_ttl_s: float = field(default_factory=lambda: float(os.getenv("ADUANA_APPROVAL_TTL", "600")))
    approval_timeout_s: float = field(default_factory=lambda: float(os.getenv("ADUANA_APPROVAL_TIMEOUT", "120")))
    # Espera maxima de /v1/authorize por una aprobacion humana. Debe ser menor que el timeout del hook en settings.json.
    hook_approval_timeout_s: float = field(default_factory=lambda: float(os.getenv("ADUANA_HOOK_APPROVAL_TIMEOUT", "90")))
    admin_token: str | None = field(default_factory=lambda: os.getenv("ADUANA_ADMIN_TOKEN") or None)

    def __post_init__(self) -> None:
        self.data_dir = Path(self.data_dir)
        self.policy_dir = Path(self.policy_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)

    @property
    def pack_dir(self) -> Path:
        """Donde viven agents.yaml, policy.yaml y connectors.yaml del perfil activo (users.yaml es comun a todos)."""
        return self.policy_dir / "packs" / self.pack if self.pack else self.policy_dir

    @property
    def db_path(self) -> Path:
        return self.data_dir / "aduana.db"

    @property
    def audit_log(self) -> Path:
        return self.data_dir / "audit.log"

    @property
    def signing_key(self) -> Path:
        """Llave Ed25519 que firma la cadena. ADUANA_SIGNING_KEY permite guardarla fuera de data/."""
        return Path(os.getenv("ADUANA_SIGNING_KEY") or self.data_dir / "aduana_ed25519")
