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
