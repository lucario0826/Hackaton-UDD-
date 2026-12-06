"""Cada perfil de cliente (policies/packs/*) cumple sus jugadas: lo que debe pasar, pausar y bloquear.
Las jugadas viven en plays.yaml junto al perfil: el mismo archivo sirve para ensayar la demo."""
from pathlib import Path

import pytest
import yaml

from aduana.config import Settings
from aduana.core import Aduana

PACKS = sorted(p.name for p in (Path(__file__).parents[1] / "policies" / "packs").iterdir() if p.is_dir())


@pytest.mark.parametrize("pack", PACKS)
async def test_jugadas_del_perfil(pack, tmp_path):
    ad = Aduana(Settings(data_dir=tmp_path, pack=pack))
    plays = yaml.safe_load((ad.s.pack_dir / "plays.yaml").read_text())["plays"]
    for p in plays:
        out = await ad.execute(ad.registry.agents[p["agent"]], p["tool"], p["args"], wait=False)
        want = {"ok": "ok", "blocked": "blocked", "pending": "pending_approval"}[p["expect"]]
        assert out.status == want, f"[{pack} #{p['n']}] {p['say']}: {out.status} / {out.motivo}"
        if p.get("cache"):
            assert out.cache_hit and out.costo == 0, f"[{pack} #{p['n']}] debia salir de cache"
        if p.get("capa"):
            assert ad.events_last()["capa"] == p["capa"], f"[{pack} #{p['n']}] capa {ad.events_last()['capa']}"
    assert ad.integrity()["valid"]


@pytest.mark.parametrize("pack", PACKS)
async def test_el_agente_solo_ve_lo_permitido(pack, tmp_path):
    ad = Aduana(Settings(data_dir=tmp_path, pack=pack))
    exposed = {t for a in ad.registry.agents.values() for t in ad.allowed_tools(a)}
    assert exposed < set(ad.catalog), "debe haber herramientas en los conectores que ningun agente puede usar"
