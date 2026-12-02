"""Servidor MCP (Model Context Protocol) de EMVy Controller.

Expone la suite EMVy a clientes MCP (Claude Code/Desktop, etc.) por **stdio**.
Filosofía: un puñado de herramientas **estructuradas** de alto valor que llaman
directo al núcleo puro y devuelven JSON, más una herramienta **catch-all**
(`emvy_run`) que ejecuta cualquier comando del CLI in-process capturando su
salida — de modo que se puede "interactuar con todo" sin reimplementar el CLI.

Efecto en los bordes: este módulo es IO (hardware, disco, stdout). El núcleo
(`emvy/core`) sigue puro. Las operaciones que **modifican una tarjeta**
(write/fuzz/magspoof/emulación) están marcadas en su docstring.

Arranque:
    emvy mcp                 # stdio (por defecto)

Registro en Claude Code:
    claude mcp add emvy -- emvyctl mcp
"""
from __future__ import annotations

import contextlib
import io
import json
from typing import Any

try:
    from mcp.server.fastmcp import FastMCP
except ModuleNotFoundError as exc:  # degradación elegante como el resto de backends
    raise SystemExit(
        "El servidor MCP requiere el extra [mcp]:\n"
        "    uv pip install --python .venv -e '.[mcp]'\n"
        "    # o: pip install 'mcp>=1.2'"
    ) from exc

from ..core import analyze as _analyze
from ..core import cardfuzz
from ..core import emv
from ..core.hexutil import from_hex, to_hex
from ..payments import iso8583
from ..project import env as _env
from ..project import store
from ..readers import registry
from ..readers.types import ReaderError
from ..session import capture as _capture
from ..session.model import CardDump, app_to_dict

mcp = FastMCP(
    "emvy",
    instructions=(
        "EMVy Controller: pruebas de seguridad AUTORIZADAS sobre tarjetas bancarias "
        "propias o de laboratorio (chip EMV/PC-SC, NFC/contactless, banda magnética, "
        "BomberCat). Las herramientas 'card_*'/'fuzz_*'/'bombercat_*' tocan hardware; "
        "las marcadas como ESCRITURA/EMISIÓN modifican tarjetas o emiten señales. "
        "Para cualquier comando no cubierto por una herramienta estructurada, usa "
        "'emvy_run' con los mismos argumentos que el CLI 'emvyctl'."
    ),
)


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def _open(reader: str | None, protocol: str = "any", timeout: float = 20.0):
    """Abre el lector resuelto por `reader` (índice/nombre/backend/id)."""
    dev = registry.resolve(reader)
    return registry.open_device(dev, protocol=protocol, timeout=timeout)


def _send_of(r):
    if r.transceive is None:
        raise ReaderError("el lector conectado no soporta APDUs (¿es de banda magnética?)")
    return r.transceive


def _active_profile() -> dict[str, bytes]:
    """Perfil de terminal del proyecto activo (o el por defecto)."""
    proj = store.active_project()
    if proj is None:
        return emv.default_terminal_profile()
    variables = store.load_project_variables(proj)
    return _env.to_terminal_profile(variables)


def _dump_to_dict(dump: CardDump) -> dict[str, Any]:
    return json.loads(dump.to_json())


def _load_capture(name: str) -> CardDump:
    proj = store.active_project()
    if proj is None:
        raise ReaderError("no hay proyecto activo")
    for p in store.list_captures(proj):
        if p.stem == name:
            return CardDump.from_json(p.read_text())
    raise ReaderError(f"captura no encontrada: {name}")


# --------------------------------------------------------------------------- #
# Lectores / hardware
# --------------------------------------------------------------------------- #
@mcp.tool()
def list_readers() -> dict[str, Any]:
    """Lista los backends disponibles y todos los lectores detectados (PC/SC, NFC, MSR, BomberCat)."""
    devices = [
        {"index": i, "name": d.name, "backend": d.backend, "id": d.id}
        for i, d in enumerate(registry.list_all_devices())
    ]
    return {"backends": registry.available_backends(), "devices": devices}


@mcp.tool()
def card_atr(reader: str | None = None) -> dict[str, Any]:
    """Lee e interpreta el ATR de la tarjeta en el lector indicado."""
    from ..core.atr import describe_atr

    with _open(reader) as r:
        atr = r.atr() if r.atr else b""
        return {"atr": to_hex(atr), "info": describe_atr(atr) if atr else None}


@mcp.tool()
def card_discover(reader: str | None = None, brute: bool = True) -> dict[str, Any]:
    """Descubre las aplicaciones EMV de la tarjeta (PPSE/PSE + bruteforce opcional)."""
    with _open(reader) as r:
        apps = emv.discover(_send_of(r), brute=brute)
        return {"applications": [app_to_dict(a) for a in apps]}


@mcp.tool()
def card_select(reader: str | None = None, aid: str | None = None) -> dict[str, Any]:
    """SELECT de un AID (o descubre si no se da) + GPO + lectura de registros (AFL)."""
    with _open(reader) as r:
        send = _send_of(r)
        if not aid:
            apps = emv.discover(send)
            if not apps:
                return {"error": "sin aplicaciones EMV"}
            aid = apps[0].aid
        app = emv.select_application(send, aid)
        app = emv.get_processing_options(send, app, _active_profile())
        app = emv.read_afl_records(send, app)
        return {"application": app_to_dict(app)}


@mcp.tool()
def card_getdata(reader: str | None = None, tag: str = "9F36") -> dict[str, Any]:
    """GET DATA de un tag EMV (p.ej. 9F36 ATC, 9F13 last online ATC, 9F17 PIN try counter)."""
    with _open(reader) as r:
        resp = emv.get_data(_send_of(r), int(tag, 16))
        return {"tag": tag, "data": to_hex(resp.data), "sw": f"{resp.sw:04X}"}


@mcp.tool()
def card_apdu(hex: str, reader: str | None = None) -> dict[str, Any]:
    """Envía un APDU crudo (hex) y devuelve la respuesta + status word. Resuelve 61xx/6Cxx."""
    with _open(reader) as r:
        resp = _send_of(r)(from_hex(hex))
        return {"data": to_hex(resp.data), "sw": f"{resp.sw:04X}"}


@mcp.tool()
def card_dump(
    reader: str | None = None,
    mode: str = "auto",
    raw: bool = False,
    save: str | None = None,
) -> dict[str, Any]:
    """Volcado completo de la tarjeta a dict JSON. mode=auto|emv|nfc. save=nombre para guardarlo en el proyecto activo."""
    with _open(reader) as r:
        dump = _capture.capture_card(
            _send_of(r),
            atr=r.atr() if r.atr else b"",
            reader=r.device.name,
            mode=mode,
            raw=raw,
        )
    result = _dump_to_dict(dump)
    if save:
        proj = store.active_project()
        if proj is None:
            result["_warning"] = "no hay proyecto activo; no se guardó"
        else:
            path = store.save_capture(proj, save, dump.to_json())
            result["_saved"] = str(path)
    return result


@mcp.tool()
def card_analyze(
    reader: str | None = None,
    capture: str | None = None,
    aid: str | None = None,
    ca_modulus: str | None = None,
) -> dict[str, Any]:
    """Análisis de seguridad EMV (AIP/AUC/CVM/ODA) de la tarjeta o de una captura guardada (`capture`=nombre)."""
    from ..session.model import tlvs_from_dump

    if capture:
        dump = _load_capture(capture)
    else:
        with _open(reader) as r:
            dump = _capture.capture_card(
                _send_of(r), atr=r.atr() if r.atr else b"", reader=r.device.name
            )
    _app, tlvs = tlvs_from_dump(dump, aid=aid)
    if tlvs is None:
        return {"error": "la captura no tiene aplicaciones EMV con TLV"}
    report = _analyze.assess(
        tlvs, ca_modulus=from_hex(ca_modulus) if ca_modulus else None
    )
    return {"summary": report.summary(), "findings": report.findings}


# --------------------------------------------------------------------------- #
# ESCRITURA en tarjeta (modifica la tarjeta) — usar solo con tarjetas propias/lab
# --------------------------------------------------------------------------- #
@mcp.tool()
def card_write(
    op: str,
    hex: str,
    reader: str | None = None,
    sfi: int = 0,
    record: int = 0,
    tag: str | None = None,
    offset: int = 0,
) -> dict[str, Any]:
    """ESCRITURA (¡modifica la tarjeta!). op=record|binary|data|append.
    record: sfi+record+hex · binary: offset+hex[+sfi] · data: tag+hex · append: sfi+hex."""
    from ..core import cardwrite

    data = from_hex(hex)
    with _open(reader) as r:
        send = _send_of(r)
        if op == "record":
            resp = cardwrite.update_record(send, sfi, record, data)
        elif op == "binary":
            resp = cardwrite.update_binary(send, offset, data, sfi=sfi or None)
        elif op == "data":
            resp = cardwrite.put_data(send, int(tag, 16), data)
        elif op == "append":
            resp = cardwrite.append_record(send, sfi, data)
        else:
            return {"error": f"op desconocida: {op}"}
    return {
        "sw": f"{resp.sw:04X}",
        "status": cardwrite.write_status(resp.sw),
        "hint": cardwrite.write_hint(resp.sw),
    }


# --------------------------------------------------------------------------- #
# Proyectos / variables / capturas
# --------------------------------------------------------------------------- #
@mcp.tool()
def project_list() -> dict[str, Any]:
    """Lista proyectos (XDG + en ruta/engagements) y el activo."""
    projects = [{"name": p.name, "path": str(p.path), "description": p.description}
                for p in store.list_projects() + store.list_path_projects()]
    return {"active": store.active_label(), "projects": projects}


@mcp.tool()
def project_new(name: str, description: str = "") -> dict[str, Any]:
    """Crea y activa un proyecto nuevo."""
    p = store.create_project(name, description)
    store.set_active(p.name)
    return {"created": p.name, "path": str(p.path)}


@mcp.tool()
def project_use(name: str) -> dict[str, Any]:
    """Activa un proyecto por nombre o ruta."""
    import os

    if os.sep in name or name.startswith("."):
        store.set_active_path(name)
    else:
        store.set_active(name)
    return {"active": store.active_label()}


@mcp.tool()
def var_list() -> dict[str, Any]:
    """Lista las variables (perfil de terminal + libres) del proyecto activo."""
    proj = store.active_project()
    if proj is None:
        return {"error": "no hay proyecto activo"}
    variables = store.load_project_variables(proj)
    return {"variables": [
        {"name": v.name, "value": v.value, "kind": v.kind, "tag": v.tag}
        for v in variables
    ]}


@mcp.tool()
def var_set(name: str, value: str, kind: str | None = None) -> dict[str, Any]:
    """Crea/actualiza una variable. kind=None usa alias terminal si existe, si no 'user'."""
    proj = store.active_project()
    if proj is None:
        return {"error": "no hay proyecto activo"}
    variables = store.load_project_variables(proj)
    variables = _env.set_var(variables, name, value, kind=kind)
    store.save_project_variables(proj, variables)
    return {"ok": True, "name": name}


@mcp.tool()
def var_del(name: str) -> dict[str, Any]:
    """Borra una variable del proyecto activo."""
    proj = store.active_project()
    if proj is None:
        return {"error": "no hay proyecto activo"}
    variables = _env.del_var(store.load_project_variables(proj), name)
    store.save_project_variables(proj, variables)
    return {"ok": True}


@mcp.tool()
def captures_list() -> dict[str, Any]:
    """Lista las capturas guardadas en el proyecto activo."""
    proj = store.active_project()
    if proj is None:
        return {"error": "no hay proyecto activo"}
    return {"captures": [p.stem for p in store.list_captures(proj)]}


@mcp.tool()
def capture_read(name: str) -> dict[str, Any]:
    """Devuelve el JSON de una captura guardada del proyecto activo."""
    return _dump_to_dict(_load_capture(name))


# --------------------------------------------------------------------------- #
# Fuzzing de terminales/POS (plantillas) — ESCRITURA/EMISIÓN con hardware
# --------------------------------------------------------------------------- #
@mcp.tool()
def fuzz_list() -> dict[str, Any]:
    """Lista las plantillas de fuzzing (banda magnética, registro EMV, NDEF)."""
    return {
        "track": [{"id": t.id, "desc": t.description} for t in cardfuzz.track_templates()],
        "card": [{"id": t.id, "desc": t.description} for t in cardfuzz.emv_templates()],
        "ndef": [{"id": t.id, "desc": t.description} for t in cardfuzz.ndef_templates()],
    }


@mcp.tool()
def fuzz_card_write(
    template: str, sfi: int, record: int, reader: str | None = None
) -> dict[str, Any]:
    """ESCRITURA: escribe una plantilla de registro EMV mutado en una tarjeta de prueba reescribible."""
    from ..core import cardwrite

    tmpl = cardfuzz.get_emv_template(cardfuzz.emv_templates(), template)
    if tmpl is None:
        return {"error": f"plantilla desconocida: {template}"}
    with _open(reader) as r:
        resp = cardwrite.update_record(_send_of(r), sfi, record, tmpl.record)
    return {"sw": f"{resp.sw:04X}", "status": cardwrite.write_status(resp.sw),
            "wrote": to_hex(tmpl.record)}


# --------------------------------------------------------------------------- #
# ISO 8583 (offline, puro)
# --------------------------------------------------------------------------- #
@mcp.tool()
def iso8583_translate(hex: str) -> dict[str, Any]:
    """Traduce/decodifica un mensaje ISO 8583 crudo (hex): MTI, bitmap y cada data element."""
    return {"translation": iso8583.translate(from_hex(hex)).text()}


# --------------------------------------------------------------------------- #
# BomberCat (serie) — EMISIÓN/MAGSPOOF emiten señales físicas
# --------------------------------------------------------------------------- #
@mcp.tool()
def bombercat_info(port: str | None = None) -> dict[str, Any]:
    """Info del dispositivo BomberCat conectado (role/state/firmware)."""
    from ..readers import bombercat

    dev = port or (bombercat.list_devices() or [None])[0]
    if dev is None:
        return {"error": "sin BomberCat detectado"}
    return bombercat.device_info(dev)


@mcp.tool()
def bombercat_magspoof(
    track1: str | None = None, track2: str | None = None, port: str | None = None
) -> dict[str, Any]:
    """EMISIÓN: emite una banda magnética (Track1/Track2) por el magspoof del BomberCat."""
    from ..readers import bombercat

    dev = port or (bombercat.list_devices() or [None])[0]
    if dev is None:
        return {"error": "sin BomberCat detectado"}
    out = bombercat.magspoof_emit(dev, track1=track1, track2=track2)
    return {"ok": True, "response": out}


@mcp.tool()
def bombercat_reboot(port: str | None = None) -> dict[str, Any]:
    """Reinicia el MCU del BomberCat (sale de un estado atascado). Re-enumera el USB CDC."""
    from ..readers import bombercat

    dev = port or (bombercat.list_devices() or [None])[0]
    if dev is None:
        return {"error": "sin BomberCat detectado"}
    return {"response": bombercat.reboot(dev)}


# --------------------------------------------------------------------------- #
# Catch-all: cualquier comando del CLI
# --------------------------------------------------------------------------- #
@mcp.tool()
def emvy_run(args: list[str]) -> dict[str, Any]:
    """Ejecuta CUALQUIER comando del CLI `emvyctl` in-process y captura su salida.
    `args` es la lista de argumentos (sin 'emvyctl'), p.ej. ["intel", "patterns"] o
    ["-r", "0", "info"]. Úsalo para todo lo que no tenga una herramienta dedicada
    (gp, payments, poc, intel, fingerprint, log, mutations, var profiles, etc.)."""
    from .. import cli

    out, err = io.StringIO(), io.StringIO()
    code = 1
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = cli.main(list(args))
        except SystemExit as e:  # argparse puede llamar sys.exit
            code = int(e.code) if isinstance(e.code, int) else 1
        except Exception as e:  # noqa: BLE001 — reportar al cliente MCP
            err.write(f"{type(e).__name__}: {e}")
    return {"exit_code": code, "stdout": out.getvalue(), "stderr": err.getvalue()}


def run(transport: str = "stdio") -> None:
    """Punto de entrada del servidor MCP (lo llama `emvy mcp`)."""
    mcp.run(transport=transport)
