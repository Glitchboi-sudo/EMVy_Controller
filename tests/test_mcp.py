"""Smoke test del servidor MCP (sin hardware, sin red).

Verifica que las herramientas se registran y que un puñado representativo
ejecuta de verdad: una pura (ISO 8583), el catch-all del CLI, el ciclo de
proyecto/variables sobre disco temporal, y una herramienta de tarjeta contra la
`fakecard` (monkeypatcheando la apertura del lector)."""
from __future__ import annotations

import asyncio

import pytest

from emvy.readers.types import DeviceInfo, OpenReader

# Guarda contra el módulo que realmente puede faltar (`mcp`): pytest>=8.2 re-lanza
# un ModuleNotFoundError si no coincide con el módulo pedido, así que importorskip
# sobre 'emvy.integrations.mcp_server' NO basta (rompería la colección en CI).
pytest.importorskip("mcp", reason="el extra [mcp] no está instalado")

from emvy.integrations import mcp_server  # noqa: E402  (tras importorskip)

import fakecard  # noqa: E402  (tras importorskip)


def _call(tool, /, **args):
    """Invoca una tool del servidor y devuelve el valor estructurado."""
    result = asyncio.run(mcp_server.mcp.call_tool(tool, args))
    # FastMCP devuelve (content, structured) en versiones recientes; el dict
    # estructurado es lo que nos interesa.
    if isinstance(result, tuple):
        return result[1]
    return result


@pytest.fixture
def xdg(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    return tmp_path


def test_tools_registered():
    tools = asyncio.run(mcp_server.mcp.list_tools())
    names = {t.name for t in tools}
    # un subconjunto representativo de cada familia + el catch-all
    for expected in ("list_readers", "card_dump", "card_write", "project_list",
                     "var_set", "iso8583_translate", "bombercat_info", "emvy_run"):
        assert expected in names, f"falta la tool {expected}"


def test_iso8583_translate_pure():
    raw = "0800202000000000000004000000000000000913154321000001"
    out = _call("iso8583_translate", hex=raw)
    assert "0800" in out["translation"]


def test_emvy_run_catchall():
    out = _call("emvy_run", args=["fuzz", "track", "list"])
    assert out["exit_code"] == 0
    assert out["stdout"]  # listó algo


def test_project_and_var_roundtrip(xdg):
    assert _call("project_new", name="lab-mcp")["created"] == "lab-mcp"
    assert any(p["name"] == "lab-mcp" for p in _call("project_list")["projects"])
    assert _call("var_set", name="amount", value="000000001500")["ok"]
    names = {v["name"] for v in _call("var_list")["variables"]}
    assert "amount" in names
    assert _call("var_del", name="amount")["ok"]
    assert "amount" not in {v["name"] for v in _call("var_list")["variables"]}


def test_card_discover_with_fakecard(monkeypatch):
    send, _state = fakecard.build_fake_card()
    dev = DeviceInfo(backend="pcsc", id="fake", name="Fake Card")

    def _fake_open(reader, protocol="any", timeout=20.0):
        return OpenReader(device=dev, close=lambda: None, transceive=send)

    monkeypatch.setattr(mcp_server, "_open", _fake_open)
    out = _call("card_discover", brute=False)
    aids = [a["aid"] for a in out["applications"]]
    assert fakecard.AID in aids
