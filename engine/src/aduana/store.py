"""Persistencia SQLite: eventos (vista del panel), cache, presupuesto, aprobaciones, revocaciones.

La integridad encadenada la aporta el audit.log de Canopy; `eventos` es solo la vista del panel.
"""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

from .schemas import TraceEvent

SCHEMA = """
CREATE TABLE IF NOT EXISTS eventos (
  seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT, hora TEXT, agente TEXT, herramienta TEXT,
  args TEXT, decision TEXT, motivo TEXT, costo INTEGER, cache_hit INTEGER,
  authorization_id TEXT, trace_id TEXT, capa TEXT, aprobacion_id TEXT);
CREATE TABLE IF NOT EXISTS cache (key TEXT PRIMARY KEY, value TEXT, expires REAL);
CREATE TABLE IF NOT EXISTS presupuesto (agente TEXT PRIMARY KEY, tope INTEGER, gastados INTEGER DEFAULT 0, ahorrados INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS aprobaciones (
  id TEXT PRIMARY KEY, agente TEXT, herramienta TEXT, args TEXT, trace_id TEXT, authorization_id TEXT,
  estado TEXT, aprobador TEXT, creada TEXT, resuelta TEXT, resultado TEXT, action_digest TEXT);
CREATE TABLE IF NOT EXISTS revocados (agente TEXT PRIMARY KEY);
"""


class Store:
    def __init__(self, path: Path):
        self._db = sqlite3.connect(str(path), check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._lock = threading.RLock()
        with self._lock:
            self._db.executescript(SCHEMA)
            cols = {r[1] for r in self._db.execute("PRAGMA table_info(aprobaciones)")}
            if "action_digest" not in cols:  # migracion de bases creadas antes
                self._db.execute("ALTER TABLE aprobaciones ADD COLUMN action_digest TEXT")
                self._db.commit()

    def _q(self, sql: str, params: tuple = ()) -> list[sqlite3.Row]:
        with self._lock:
            cur = self._db.execute(sql, params)
            self._db.commit()
            return cur.fetchall()

    def _exec(self, sql: str, params: tuple = ()) -> int:
        """Ejecuta y devuelve filas afectadas (para operaciones atomicas tipo compare-and-set)."""
        with self._lock:
            cur = self._db.execute(sql, params)
            self._db.commit()
            return cur.rowcount

    def reset_all(self) -> None:
        for t in ("eventos", "cache", "aprobaciones", "revocados"):
            self._q(f"DELETE FROM {t}")
        self._q("UPDATE presupuesto SET gastados=0, ahorrados=0")

    # --- eventos ---
    def add_event(self, e: TraceEvent) -> None:
        self._q(
            "INSERT INTO eventos (id,hora,agente,herramienta,args,decision,motivo,costo,cache_hit,authorization_id,trace_id,capa,aprobacion_id)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (e.id, e.hora, e.agente, e.herramienta, json.dumps(e.args, ensure_ascii=False), e.decision, e.motivo,
             e.costo, int(e.cache_hit), e.authorization_id, e.trace_id, e.capa, e.aprobacion_id),
        )

    def events(self, since: int = 0, limit: int = 200) -> list[dict[str, Any]]:
        rows = self._q("SELECT * FROM eventos WHERE seq>? ORDER BY seq ASC LIMIT ?", (since, limit))
        out = []
        for r in rows:
            d = dict(r)
            d["args"] = json.loads(d["args"])
            d["cache_hit"] = bool(d["cache_hit"])
            out.append(d)
        return out

    # --- cache ---
    def cache_get(self, key: str) -> str | None:
        rows = self._q("SELECT value, expires FROM cache WHERE key=?", (key,))
        if rows and rows[0]["expires"] > time.time():
            return rows[0]["value"]
        return None

    def cache_set(self, key: str, value: str, ttl: int) -> None:
        self._q("INSERT OR REPLACE INTO cache VALUES (?,?,?)", (key, value, time.time() + ttl))

    # --- presupuesto ---
    def ensure_budget(self, agent: str, tope: int) -> None:
        self._q("INSERT OR IGNORE INTO presupuesto (agente,tope) VALUES (?,?)", (agent, tope))

    def budget(self, agent: str) -> dict[str, int]:
        r = self._q("SELECT * FROM presupuesto WHERE agente=?", (agent,))[0]
        return {"tope": r["tope"], "gastados": r["gastados"], "ahorrados": r["ahorrados"],
                "restantes": max(0, r["tope"] - r["gastados"])}

    def add_spent(self, agent: str, n: int) -> None:
        self._q("UPDATE presupuesto SET gastados=gastados+? WHERE agente=?", (n, agent))

    def reserve(self, agent: str, n: int) -> bool:
        """Reserva creditos de forma atomica: falla si superaria el tope (evita carreras)."""
        return self._exec("UPDATE presupuesto SET gastados=gastados+? WHERE agente=? AND gastados+?<=tope", (n, agent, n)) == 1

    def release(self, agent: str, n: int) -> None:
        self._q("UPDATE presupuesto SET gastados=MAX(0,gastados-?) WHERE agente=?", (n, agent))

    def add_saved(self, agent: str, n: int) -> None:
        self._q("UPDATE presupuesto SET ahorrados=ahorrados+? WHERE agente=?", (n, agent))

    # --- revocaciones ---
    def revoke(self, agent: str) -> None:
        self._q("INSERT OR IGNORE INTO revocados VALUES (?)", (agent,))

    def restore(self, agent: str) -> None:
        self._q("DELETE FROM revocados WHERE agente=?", (agent,))

    def is_revoked(self, agent: str) -> bool:
        return bool(self._q("SELECT 1 FROM revocados WHERE agente=?", (agent,)))

    # --- aprobaciones ---
    def add_approval(self, row: dict[str, Any]) -> None:
        self._q("INSERT INTO aprobaciones (id,agente,herramienta,args,trace_id,authorization_id,estado,creada,action_digest) VALUES (?,?,?,?,?,?,?,?,?)",
                (row["id"], row["agente"], row["herramienta"], json.dumps(row["args"], ensure_ascii=False),
                 row["trace_id"], row["authorization_id"], "pendiente", row["creada"], row.get("action_digest", "")))

    def approval(self, id: str) -> dict[str, Any] | None:
        r = self._q("SELECT * FROM aprobaciones WHERE id=?", (id,))
        if not r:
            return None
        d = dict(r[0])
        d["args"] = json.loads(d["args"])
        d["resultado"] = json.loads(d["resultado"]) if d["resultado"] else None
        return d

    def approvals(self, estado: str | None = None) -> list[dict[str, Any]]:
        rows = self._q("SELECT id FROM aprobaciones" + (" WHERE estado=?" if estado else "") + " ORDER BY creada DESC",
                       (estado,) if estado else ())
        return [self.approval(r["id"]) for r in rows]  # type: ignore[misc]

    def claim_approval(self, id: str) -> bool:
        """Compare-and-set: solo UNA peticion puede pasar de 'pendiente' a 'ejecutando'."""
        return self._exec("UPDATE aprobaciones SET estado='ejecutando' WHERE id=? AND estado='pendiente'", (id,)) == 1

    def resolve_approval(self, id: str, estado: str, aprobador: str, resuelta: str, resultado: dict | None) -> None:
        self._q("UPDATE aprobaciones SET estado=?, aprobador=?, resuelta=?, resultado=? WHERE id=? AND estado IN ('pendiente','ejecutando')",
                (estado, aprobador, resuelta, json.dumps(resultado, ensure_ascii=False) if resultado else None, id))
