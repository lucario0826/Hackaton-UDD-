"""Autenticacion de PERSONAS en el panel: correo + codigo TOTP (Google Authenticator), sin contrasenas.

- Alta (una vez): enlace de invitacion enviado al correo autorizado -> QR -> primer codigo.
- Login: correo + 6 digitos. Sesion en cookie HttpOnly/SameSite=Strict (solo se guarda el hash del token).
- Step-up: aprobar acciones exige un codigo fresco; el aprobador sale de la sesion, no de texto libre.
- Defensas: limite de intentos, codigo de un solo uso, secretos TOTP cifrados (Fernet), sin enumeracion fuerte.
El correo real (SMTP/Resend) se conecta en `Mailer`; en demo cae en la bandeja de desarrollo (/dev/inbox).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pyotp
import yaml
from cryptography.fernet import Fernet, InvalidToken

from .schemas import now_iso
from .store import Store

ROLES = {"viewer": 1, "approver": 2, "admin": 3}
SESSION_TTL_S = 8 * 3600
INVITE_TTL_S = 15 * 60
MAX_FAILS, MAX_FAILS_IP, FAIL_WINDOW_S = 5, 30, 15 * 60
ISSUER = "Centinela para agentes"


@dataclass
class Principal:
    email: str
    name: str
    role: str

    def can(self, role: str) -> bool:
        return ROLES[self.role] >= ROLES[role]


class AuthError(Exception):
    def __init__(self, msg: str, status: int = 401):
        super().__init__(msg)
        self.status = status


def _h(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


class Auth:
    def __init__(self, store: Store, data_dir: Path, users_file: Path, demo: bool):
        self.store, self.demo = store, demo
        self._fails: dict[str, list[float]] = {}
        self._lock = threading.Lock()
        self.inbox: list[dict[str, Any]] = []  # bandeja de desarrollo (solo demo)
        key_file = data_dir / "auth.key"
        if not key_file.exists():
            key_file.write_text(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())
            key_file.chmod(0o600)
        self._fernet = Fernet(key_file.read_text().strip().encode())
        self.users = self._load(users_file)

    # ---------- usuarios ----------
    @staticmethod
    def _load(path: Path) -> dict[str, dict[str, str]]:
        if not path.exists():
            return {}
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        out = {}
        for u in data.get("users", []):
            if u.get("role") not in ROLES:
                raise ValueError(f"Rol invalido para {u.get('email')}: {u.get('role')}")
            out[u["email"].strip().lower()] = {"name": u["name"], "role": u["role"]}
        return out

    def _row(self, email: str) -> dict[str, Any] | None:
        r = self.store._q("SELECT * FROM usuarios WHERE email=?", (email,))
        return dict(r[0]) if r else None

    def _secret(self, row: dict[str, Any]) -> str:
        return self._fernet.decrypt(row["totp_secret"].encode()).decode()

    def principal(self, email: str) -> Principal:
        u = self.users[email]
        return Principal(email, u["name"], u["role"])

    # ---------- limite de intentos ----------
    def _check_locked(self, *keys: str) -> None:
        now = time.time()
        with self._lock:
            for k in keys:
                self._fails[k] = [t for t in self._fails.get(k, []) if now - t < FAIL_WINDOW_S]
                if len(self._fails[k]) >= (MAX_FAILS_IP if k.startswith("ip:") else MAX_FAILS):
                    raise AuthError("Demasiados intentos. Espera unos minutos.", 429)

    def clear_limits(self) -> None:
        with self._lock:
            self._fails.clear()

    def _fail(self, *keys: str) -> None:
        with self._lock:
            for k in keys:
                self._fails.setdefault(k, []).append(time.time())

    def _ok(self, *keys: str) -> None:
        with self._lock:
            for k in keys:
                self._fails.pop(k, None)

    # ---------- alta ----------
    def start(self, email: str, ip: str, base_url: str) -> dict[str, str]:
        email = email.strip().lower()
        self._check_locked(f"ip:{ip}", f"u:{email}")
        row = self._row(email)
        if email in self.users and row and row["enrolled"]:
            return {"step": "code"}
        if email in self.users:  # autorizado y sin alta: enlace de un solo uso al correo
            self._send_invite(email, base_url)
        else:
            self._fail(f"ip:{ip}")  # frena el barrido de correos
        return {"step": "enroll", "message": "Si tu correo esta autorizado, te enviamos un enlace de alta."}

    def _send_invite(self, email: str, base_url: str) -> None:
        token = secrets.token_urlsafe(24)
        self.store._q("DELETE FROM invitaciones WHERE email=?", (email,))
        self.store._q("INSERT INTO invitaciones (token_hash,email,expira) VALUES (?,?,?)",
                      (_h(token), email, time.time() + INVITE_TTL_S))
        link = f"{base_url}/?enroll={token}"
        Mailer(self).send(email, "Activa tu acceso a Centinela para agentes",
                          f"Abre este enlace para vincular tu app de autenticacion (valido 15 min):\n{link}")

    def _invite(self, token: str) -> dict[str, Any]:
        r = self.store._q("SELECT * FROM invitaciones WHERE token_hash=?", (_h(token),))
        if not r or r[0]["expira"] < time.time():
            raise AuthError("Enlace invalido o vencido. Solicita uno nuevo.", 400)
        return dict(r[0])

    def enroll_info(self, token: str) -> dict[str, Any]:
        inv = self._invite(token)
        email = inv["email"]
        row = self._row(email)
        if row and not row["enrolled"]:  # recargar la pagina de alta no debe invalidar el QR ya escaneado
            secret = self._secret(row)
            backup = json.loads(self._fernet.decrypt(row["backup"].encode()).decode())
        else:
            secret = pyotp.random_base32()
            backup = [secrets.token_hex(4) for _ in range(6)]
            self.store._q("INSERT INTO usuarios (email,totp_secret,enrolled,last_login_step,last_stepup_step,backup) VALUES (?,?,0,0,0,?) "
                          "ON CONFLICT(email) DO UPDATE SET totp_secret=excluded.totp_secret, enrolled=0, backup=excluded.backup",
                          (email, self._fernet.encrypt(secret.encode()).decode(),
                           self._fernet.encrypt(json.dumps(backup).encode()).decode()))
        uri = pyotp.TOTP(secret).provisioning_uri(name=email, issuer_name=ISSUER)
        return {"email": email, "otpauth_uri": uri, "secret": secret, "backup_codes": backup}

    def enroll_confirm(self, token: str, code: str, ip: str) -> tuple[Principal, str]:
        inv = self._invite(token)
        email = inv["email"]
        self._check_locked(f"ip:{ip}", f"u:{email}")
        row = self._row(email)
        if not row:
            raise AuthError("Abre primero el enlace de alta.", 400)
        step = self._verify(self._secret(row), code, 0)
        if step is None:
            self._fail(f"ip:{ip}", f"u:{email}")
            raise AuthError("Codigo incorrecto.")
        plain = json.loads(self._fernet.decrypt(row["backup"].encode()).decode())
        self.store._q("UPDATE usuarios SET enrolled=1, last_login_step=?, backup=? WHERE email=?",
                      (step, json.dumps([_h(b) for b in plain]), email))
        self.store._q("DELETE FROM invitaciones WHERE email=?", (email,))
        self._ok(f"ip:{ip}", f"u:{email}")
        return self.principal(email), self._new_session(email)

    # ---------- login / sesion ----------
    @staticmethod
    def _verify(secret: str, code: str, last_step: int) -> int | None:
        """Devuelve el paso TOTP aceptado (ventana +-1) si es posterior a `last_step`; None si no vale."""
        code = (code or "").strip().replace(" ", "")
        if not (code.isdigit() and len(code) == 6):
            return None
        totp, now = pyotp.TOTP(secret), int(time.time())
        for off in (0, -1, 1):
            step = now // 30 + off
            if hmac.compare_digest(totp.generate_otp(step), code):
                return step if step > last_step else None
        return None

    def login(self, email: str, code: str, ip: str) -> tuple[Principal, str]:
        email = email.strip().lower()
        self._check_locked(f"ip:{ip}", f"u:{email}")
        row = self._row(email)
        if email not in self.users or not row or not row["enrolled"]:
            self._fail(f"ip:{ip}", f"u:{email}")
            raise AuthError("Correo o codigo incorrecto.")
        step = self._verify(self._secret(row), code, row["last_login_step"])
        if step is None and not self._use_backup(row, code):  # tambien aplica a codigo ya usado
            self._fail(f"ip:{ip}", f"u:{email}")
            raise AuthError("Correo o codigo incorrecto.")
        if step is not None:
            self.store._q("UPDATE usuarios SET last_login_step=? WHERE email=?", (step, email))
        self._ok(f"ip:{ip}", f"u:{email}")
        return self.principal(email), self._new_session(email)

    def _use_backup(self, row: dict[str, Any], code: str) -> bool:
        """Codigo de respaldo (8 hex, un solo uso) para quien perdio el celular."""
        code = (code or "").strip().lower()
        if len(code) != 8:
            return False
        hashes = json.loads(row["backup"] or "[]")
        h = _h(code)
        if h not in hashes:
            return False
        hashes.remove(h)
        self.store._q("UPDATE usuarios SET backup=? WHERE email=?", (json.dumps(hashes), row["email"]))
        return True

    def _new_session(self, email: str) -> str:
        sid = secrets.token_urlsafe(32)
        self.store._q("INSERT INTO sesiones (sid_hash,email,expira) VALUES (?,?,?)", (_h(sid), email, time.time() + SESSION_TTL_S))
        return sid

    def from_session(self, sid: str | None) -> Principal | None:
        if not sid:
            return None
        r = self.store._q("SELECT email, expira FROM sesiones WHERE sid_hash=?", (_h(sid),))
        if not r or r[0]["expira"] < time.time() or r[0]["email"] not in self.users:
            return None
        return self.principal(r[0]["email"])

    def logout(self, sid: str | None) -> None:
        if sid:
            self.store._q("DELETE FROM sesiones WHERE sid_hash=?", (_h(sid),))

    # ---------- step-up (aprobar) ----------
    def step_up(self, p: Principal, code: str, ip: str) -> None:
        self._check_locked(f"u:{p.email}", f"ip:{ip}")
        row = self._row(p.email)
        if not row or not row["enrolled"]:
            raise AuthError("Usuario sin alta.", 403)
        # contador unico por usuario: el codigo con el que entraste no sirve para aprobar; hace falta uno posterior
        step = self._verify(self._secret(row), code, row["last_login_step"])
        if step is None:
            self._fail(f"u:{p.email}", f"ip:{ip}")
            raise AuthError("Codigo incorrecto o ya usado. Espera el siguiente codigo de tu app.", 403)
        self.store._q("UPDATE usuarios SET last_login_step=? WHERE email=?", (step, p.email))
        self._ok(f"u:{p.email}", f"ip:{ip}")

    # ---------- admin ----------
    def reset_enrollment(self, email: str) -> None:
        email = email.strip().lower()
        if email not in self.users:
            raise KeyError(email)
        self.store._q("DELETE FROM usuarios WHERE email=?", (email,))
        self.store._q("DELETE FROM sesiones WHERE email=?", (email,))


class Mailer:
    """Punto unico de salida de correo. Demo: bandeja de desarrollo + consola. Produccion: SMTP/Resend aqui."""

    def __init__(self, auth: Auth):
        self.auth = auth

    def send(self, to: str, subject: str, body: str) -> None:
        if self.auth.demo:
            self.auth.inbox.insert(0, {"to": to, "subject": subject, "body": body, "at": now_iso()})
            print(f"\n  [bandeja de desarrollo] Para {to}: {body.splitlines()[-1]}\n", flush=True)
        # Sin ADUANA_DEMO y sin proveedor configurado no se envia nada (fallo cerrado).
