import pytest

from aduana.config import Settings
from aduana.core import Aduana


@pytest.fixture(autouse=True)
def _nunca_gastar_creditos_reales(monkeypatch):
    """Los tests jamas llaman a Croma/Firecrawl reales aunque exista engine/.env."""
    monkeypatch.setenv("ADUANA_OFFLINE", "1")


@pytest.fixture
def aduana(tmp_path):
    return Aduana(Settings(data_dir=tmp_path))


@pytest.fixture(autouse=True)
def _maquina_recien_encendida(monkeypatch):
    """time.monotonic() cuenta desde el arranque de la maquina. Con el reloj cerca de cero, un "nunca verificado"
    guardado como 0.0 parecia "recien verificado" y el pinning se saltaba: en una laptop con horas encendida no se ve."""
    import time
    real, t0 = time.monotonic, time.monotonic()
    monkeypatch.setattr(time, "monotonic", lambda: real() - t0 + 5.0)
