"""Login de personas: correo + TOTP, sin contrasenas. Step-up al aprobar, roles y defensas."""
import re
import time

import pyotp
import pytest
from fastapi.testclient import TestClient

from aduana import dlp
from aduana.app import create_app
from aduana.config import Settings

H = {"X-Requested-With": "aduana"}
JEFE, AUDITOR = "jefe.compliance@demo.cl", "auditor@demo.cl"


@pytest.fixture
def client(tmp_path):
    return TestClient(create_app(Settings(data_dir=tmp_path, demo=True, admin_token="svc-token-123")))


def enroll(client, email):
    r = client.post("/v1/auth/start", json={"email": email}, headers=H)
    assert r.json()["step"] == "enroll"
    link = client.get("/v1/dev/inbox").json()[0]["body"].splitlines()[-1]
    token = re.search(r"enroll=(.+)$", link).group(1)
    info = client.get(f"/v1/auth/enroll?token={token}").json()
    totp = pyotp.TOTP(info["secret"])
    r = client.post("/v1/auth/enroll/confirm", json={"token": token, "code": totp.now()}, headers=H)
    assert r.status_code == 200, r.text
    return totp


def at(totp, steps):  # codigo de un paso 30 s posterior (valido por la ventana +-1)
    return totp.at(time.time() + 30 * steps)


def test_alta_y_login_sin_contrasena(client):
    totp = enroll(client, JEFE)
    assert client.get("/v1/auth/me").json()["role"] == "admin"
    client.post("/v1/auth/logout", headers=H)
    assert client.get("/v1/auth/me").status_code == 401
    assert client.post("/v1/auth/start", json={"email": JEFE}, headers=H).json()["step"] == "code"
    # el codigo del alta ya se uso: no sirve para entrar (anti-reuso); el del paso siguiente si
    assert client.post("/v1/auth/login", json={"email": JEFE, "code": totp.now()}, headers=H).status_code == 401
    ok = client.post("/v1/auth/login", json={"email": JEFE, "code": at(totp, 1)}, headers=H)
    assert ok.status_code == 200 and "aduana_session" in ok.cookies


def test_correo_no_autorizado_no_recibe_enlace_ni_entra(client):
    r = client.post("/v1/auth/start", json={"email": "intruso@x.cl"}, headers=H)
    assert r.json()["step"] == "enroll"
    assert client.get("/v1/dev/inbox").json() == []
    assert client.post("/v1/auth/login", json={"email": "intruso@x.cl", "code": "123456"}, headers=H).status_code == 401


def test_bloqueo_tras_5_intentos(client):
    enroll(client, JEFE)
    client.post("/v1/auth/logout", headers=H)
    for _ in range(5):
        assert client.post("/v1/auth/login", json={"email": JEFE, "code": "000000"}, headers=H).status_code == 401
    assert client.post("/v1/auth/login", json={"email": JEFE, "code": "000000"}, headers=H).status_code == 429


def test_panel_exige_sesion_pero_servicio_sigue(client):
    assert client.get("/v1/admin/overview").status_code == 401
    assert client.get("/v1/admin/overview", headers={"X-Admin-Token": "svc-token-123"}).status_code == 200


def test_viewer_no_aprueba_ni_revoca(client):
    enroll(client, AUDITOR)
    assert client.get("/v1/admin/overview").status_code == 200
    assert client.post("/v1/admin/agents/fintech_01/revoke", headers=H).status_code == 403
    assert client.post("/v1/admin/approvals/x/decide", json={"decision": "approve", "code": "000000"}, headers=H).status_code == 403


async def test_aprobar_exige_codigo_fresco_y_firma_con_la_sesion(tmp_path):
    app = create_app(Settings(data_dir=tmp_path, demo=True, admin_token="svc-token-123"))
    client, a = TestClient(app), app.state.aduana
    totp = enroll(client, JEFE)
    out = await a.execute(a.registry.agents["fintech_01"], "payments.approve_credit_line", {"cliente": "A", "monto_uf": 100}, wait=False)
    url = f"/v1/admin/approvals/{out.aprobacion_id}/decide"
    # sin codigo, o con el mismo codigo del login (ya usado), no aprueba
    assert client.post(url, json={"decision": "approve"}, headers=H).status_code == 403
    assert client.post(url, json={"decision": "approve", "code": "000000"}, headers=H).status_code == 403
    assert a.store.approval(out.aprobacion_id)["estado"] == "pendiente"
    # sin encabezado anti-CSRF tampoco
    assert client.post(url, json={"decision": "approve", "code": at(totp, 1)}).status_code == 403
    r = client.post(url, json={"decision": "approve", "code": at(totp, 1), "approver": "otro_nombre"}, headers=H)
    assert r.status_code == 200 and r.json()["status"] == "ok"
    assert a.store.approval(out.aprobacion_id)["aprobador"] == "Jefe de Compliance <jefe.compliance@demo.cl>"  # no el texto libre


def test_bandeja_de_desarrollo_solo_en_demo(tmp_path):
    c = TestClient(create_app(Settings(data_dir=tmp_path, demo=False, admin_token="svc-token-123")))
    assert c.get("/v1/dev/inbox").status_code == 404


def test_id_largo_de_la_cmf_no_se_redacta_como_tarjeta():
    # 16 digitos que pasan Luhn por azar, sin formato de tarjeta: es un id, no una tarjeta
    n = next(str(10**15 + i) for i in range(10**5) if dlp._luhn(str(10**15 + i)) and not dlp._BRAND.match(str(10**15 + i)))
    assert dlp.redact(f"id {n}") == f"id {n}" and dlp.find_secrets(n) == []
    assert "REDACTED:CARD_NUMBER" in dlp.redact("tarjeta 4111 1111 1111 1111")
    assert "CARD_NUMBER" in dlp.find_secrets("4111111111111111")


def test_fallos_de_un_usuario_no_bloquean_a_otro(client):
    enroll(client, JEFE)
    client.post("/v1/auth/logout", headers=H)
    for _ in range(6):  # un correo mal escrito / atacante no deja sin acceso al resto
        client.post("/v1/auth/login", json={"email": "otro@x.cl", "code": "000000"}, headers=H)
    r = client.post("/v1/auth/start", json={"email": JEFE}, headers=H)
    assert r.status_code == 200 and r.json()["step"] == "code"


def test_codigo_de_respaldo_entra_una_sola_vez(client):
    client.post("/v1/auth/start", json={"email": JEFE}, headers=H)
    token = re.search(r"enroll=(.+)$", client.get("/v1/dev/inbox").json()[0]["body"].splitlines()[-1]).group(1)
    info = client.get(f"/v1/auth/enroll?token={token}").json()
    again = client.get(f"/v1/auth/enroll?token={token}").json()  # recargar no cambia secreto ni respaldos
    assert again["secret"] == info["secret"] and again["backup_codes"] == info["backup_codes"]
    client.post("/v1/auth/enroll/confirm", json={"token": token, "code": pyotp.TOTP(info["secret"]).now()}, headers=H)
    client.post("/v1/auth/logout", headers=H)
    b = info["backup_codes"][0]
    assert client.post("/v1/auth/login", json={"email": JEFE, "code": b}, headers=H).status_code == 200
    client.post("/v1/auth/logout", headers=H)
    assert client.post("/v1/auth/login", json={"email": JEFE, "code": b}, headers=H).status_code == 401


def test_aprobar_exige_codigo_posterior_al_de_login(client):
    totp = enroll(client, JEFE)
    client.post("/v1/auth/logout", headers=H)
    client.post("/v1/auth/login", json={"email": JEFE, "code": at(totp, 1)}, headers=H)
    # el mismo codigo del login no sirve para aprobar
    r = client.post("/v1/admin/approvals/x/decide", json={"decision": "approve", "code": at(totp, 1)}, headers=H)
    assert r.status_code == 403
