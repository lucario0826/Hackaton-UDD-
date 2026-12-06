"""API que consume el panel: integridad con punto de quiebre, reset, alterar/restaurar y evidencia firmada."""
import pytest
from fastapi.testclient import TestClient

from aduana.app import create_app
from aduana.config import Settings


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("ADUANA_ADMIN_TOKEN", "t" * 20)
    monkeypatch.setenv("ADUANA_DEMO", "1")
    app = create_app(Settings(data_dir=tmp_path))
    with TestClient(app) as c:
        c.headers["X-Admin-Token"] = "t" * 20
        yield c, app.state.aduana


async def seed(aduana):
    a = aduana.registry.agents["fintech_01"]
    await aduana.execute(a, "croma.cmf_sanctions_search", {"query": "banco"})
    await aduana.execute(a, "croma.cmf_sanctions_search", {"query": "banco"})
    await aduana.execute(a, "payments.approve_credit_line", {"cliente": "A", "monto_uf": 9500})


async def test_tamper_se_detecta_en_el_registro_exacto_y_restore_lo_arregla(client):
    c, aduana = client
    await seed(aduana)
    assert c.get("/v1/admin/integrity").json()["valid"] is True
    n = c.post("/v1/admin/demo/tamper").json()["tampered_entry"]
    bad = c.get("/v1/admin/integrity").json()
    assert bad["valid"] is False and bad["broken_at"] == n
    assert c.post("/v1/admin/demo/restore").json()["restored"] is True
    assert c.get("/v1/admin/integrity").json()["valid"] is True


async def test_reset_deja_la_demo_como_nueva(client):
    c, aduana = client
    await seed(aduana)
    assert c.get("/v1/admin/overview").json()["totals"]["eventos"] > 0
    c.post("/v1/admin/demo/reset")
    ov = c.get("/v1/admin/overview").json()
    assert ov["totals"]["eventos"] == 0 and ov["totals"]["creditos_gastados"] == 0 and ov["integrity"]["valid"] is True
    a = aduana.registry.agents["fintech_01"]
    first = await aduana.execute(a, "croma.cmf_sanctions_search", {"query": "banco"})
    assert first.cache_hit is False and first.costo == 1  # el cache tambien se reinicio


async def test_overview_muestra_que_la_aduana_expone_pocas_de_las_tools_de_croma(client):
    c, _ = client
    cat = c.get("/v1/admin/overview").json()["catalog"]
    assert cat["croma_total"] > 400 and 0 < cat["croma_exposed"] <= 7


async def test_evidencia_firmada(client):
    c, aduana = client
    await seed(aduana)
    ev = c.get("/v1/admin/evidence").json()
    assert ev["signature"]["algorithm"] == "HMAC-SHA256" and len(ev["signature"]["hmac"]) == 64
    assert ev["integrity"]["valid"] and ev["audit_entries"] and ev["events"]


def test_endpoints_de_demo_apagados_sin_flag(tmp_path, monkeypatch):
    monkeypatch.setenv("ADUANA_ADMIN_TOKEN", "t" * 20)
    monkeypatch.delenv("ADUANA_DEMO", raising=False)
    with TestClient(create_app(Settings(data_dir=tmp_path))) as c:
        c.headers["X-Admin-Token"] = "t" * 20
        assert c.post("/v1/admin/demo/reset").status_code == 403
        assert c.post("/v1/admin/demo/tamper").status_code == 403
