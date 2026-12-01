"""Perfil de emulación **MSD** (Magnetic Stripe Data) contactless — Fase N1 de
`docs/salmg/nfcopy.md` (puerto puro del script NFCopy de Salvador Mendoza,
`tmp/nfcopy/NFCopy.py`).

MSD es el camino contactless más viejo y simple: el GPO devuelve el AIP+AFL en
**formato `80`** (plano, sin criptograma dentro) y el criptograma, si lo hay,
va aparte; algunos kernels de terminal **caen a MSD** cuando el qVSDC no
cuadra. Esto es justo lo contrario del perfil **qVSDC** que ya emula
`firmware/EMVyBomberCat` (`EMUEMV`): ahí el GPO responde en formato `77` con el
criptograma (IAD/AC/ATC/CID) empaquetado dentro.

Módulo **puro** (sin IO, sin hardware, sin estado global): construye las
cuatro respuestas *canned* del flujo MSD con `core.tlv` — el inverso/paralelo
de lo que hoy hace el firmware en C++ (`emvBuildPpseFci`/`emvBuildGpoResp`/
`emvBuildRecord`) — y un dispatcher (`msd_send`) que las sirve como un
`Transceiver`, para poder manejar un flujo EMV completo (vía `core.emv`) o
testear la emulación sin hardware ni firmware.

Valores Visa de referencia (los mismos `VISAMSD[...]` de NFCopy):
AID `A0000000031010`, etiqueta "VISA CREDIT", PDOL que solo pide el TTQ
(`9F66`, 2 bytes), AIP `0080` (MSD soportado; sin SDA/DDA/CDA), AFL
`08010100` (SFI 1, registros 1-1) y Track2 `4006884501025442D24092010339000037556F`
(PAN `4006884501025442`, expiry `2409`, servicio `201`, discrecional
`0339000037556` + relleno `F`).
"""
from __future__ import annotations

from typing import TYPE_CHECKING

from . import tlv
from .aids import PPSE
from .apdu import (
    CLA_ISO,
    CLA_PROP,
    INS_GET_PROCESSING_OPTIONS,
    INS_READ_RECORD,
    INS_SELECT,
    APDU,
    Response,
    Transceiver,
)
from .hexutil import from_hex
from .track import build_track2_emv

if TYPE_CHECKING:  # evita el ciclo core<->payments en tiempo de import
    from ..payments.emvcard import EmvCard

# ---------------------------------------------------------------------------
# Valores Visa de referencia (NFCopy `VISAMSD[...]`)
# ---------------------------------------------------------------------------
DEFAULT_AID = from_hex("A0000000031010")            # Visa credit/debit
DEFAULT_LABEL = b"VISA CREDIT"
DEFAULT_PDOL = from_hex("9F6602")                    # pide solo el TTQ (9F66, 2 bytes)
DEFAULT_AIP_MSD = from_hex("0080")                   # MSD soportado; sin SDA/DDA/CDA
DEFAULT_AFL = from_hex("08010100")                   # SFI 1, registros 1-1
DEFAULT_PRIORITY = b"\x01"

DEFAULT_PAN = "4006884501025442"
DEFAULT_EXPIRY = "2409"            # YYMM
DEFAULT_SERVICE_CODE = "201"
DEFAULT_DISCRETIONARY = "0339000037556"
DEFAULT_TRACK2 = from_hex(
    build_track2_emv(DEFAULT_PAN, DEFAULT_EXPIRY, DEFAULT_SERVICE_CODE,
                      DEFAULT_DISCRETIONARY)
)  # == "4006884501025442D24092010339000037556F" (19 bytes, idéntico a NFCopy)


# ---------------------------------------------------------------------------
# Constructores de respuestas canned (cada uno, puro y pequeño)
# ---------------------------------------------------------------------------
def ppse_fci(aid: bytes = DEFAULT_AID, *, priority: bytes = DEFAULT_PRIORITY) -> bytes:
    """FCI de `SELECT PPSE` (2PAY.SYS.DDF01): anuncia `aid` como única app
    contactless (equivalente a `VISAMSD[0]` de NFCopy)."""
    app = tlv.TLV("61", b"", [
        tlv.tlv("4F", aid),
        tlv.tlv("87", priority),
    ], constructed=True)
    disc = tlv.TLV("BF0C", b"", [app], constructed=True)
    a5 = tlv.TLV("A5", b"", [disc], constructed=True)
    fci = tlv.TLV("6F", b"", [
        tlv.tlv("84", PPSE),
        a5,
    ], constructed=True)
    return tlv.encode_tlv(fci)


def aid_fci(
    aid: bytes = DEFAULT_AID,
    *,
    label: bytes = DEFAULT_LABEL,
    pdol: bytes = DEFAULT_PDOL,
) -> bytes:
    """FCI de `SELECT AID`: DF name + etiqueta de aplicación + PDOL (9F38)
    (equivalente a `VISAMSD[1]`)."""
    a5 = tlv.TLV("A5", b"", [
        tlv.tlv("50", label),
        tlv.tlv("9F38", pdol),
    ], constructed=True)
    fci = tlv.TLV("6F", b"", [
        tlv.tlv("84", aid),
        a5,
    ], constructed=True)
    return tlv.encode_tlv(fci)


def gpo_msd(aip: bytes = DEFAULT_AIP_MSD, afl: bytes = DEFAULT_AFL) -> bytes:
    """Respuesta de GPO en **formato `80`** (tag 80 primitivo = AIP + AFL
    concatenados, sin criptograma): la distinción MSD frente al formato `77`
    (qVSDC) que usa el firmware hoy. Equivalente a `VISAMSD[2]`."""
    return tlv.encode_tlv(tlv.tlv("80", bytes(aip) + bytes(afl)))


def record_msd(track2: bytes = DEFAULT_TRACK2, *, pan: str | None = None) -> bytes:
    """Plantilla `70` de `READ RECORD`: Track2 (tag 57), y opcionalmente el PAN
    comprimido (tag 5A) si se pide explícitamente. Por defecto (sin `pan`)
    reproduce byte a byte `VISAMSD[3]` de NFCopy (solo tag 57)."""
    children = []
    if pan:
        digits = "".join(ch for ch in pan if ch.isdigit())
        if len(digits) % 2:
            digits += "F"
        children.append(tlv.tlv("5A", from_hex(digits)))
    children.append(tlv.tlv("57", track2))
    return tlv.encode_tlv(tlv.TLV("70", b"", children, constructed=True))


# ---------------------------------------------------------------------------
# Resolución de datos de tarjeta (EmvCard u overrides explícitos)
# ---------------------------------------------------------------------------
def _resolve_fields(
    card: "EmvCard | None",
    aid: bytes | None,
    track2: bytes | None,
    pan: str | None,
    expiry: str | None,
) -> tuple[bytes, bytes, str | None]:
    """Resuelve `(aid, track2, pan_para_5A)` efectivos.

    Prioridad: override explícito > campo del `EmvCard` > valores Visa de
    NFCopy por defecto. Si se da `pan`/`expiry` (y no un `track2` explícito),
    el Track2 se reconstruye con `core.track.build_track2_emv` conservando el
    código de servicio/discrecional por defecto.
    """
    eff_aid = aid
    if eff_aid is None and card is not None and card.aid:
        eff_aid = from_hex(card.aid)
    if eff_aid is None:
        eff_aid = DEFAULT_AID

    eff_pan = pan
    if eff_pan is None and card is not None and card.pan_digits:
        eff_pan = card.pan_digits

    eff_track2 = track2
    if eff_track2 is None and (pan is not None or expiry is not None):
        eff_track2 = from_hex(build_track2_emv(
            pan or eff_pan or DEFAULT_PAN,
            expiry or DEFAULT_EXPIRY,
            DEFAULT_SERVICE_CODE,
            DEFAULT_DISCRETIONARY,
        ))
    if eff_track2 is None and card is not None and card.track2:
        eff_track2 = from_hex(card.track2)
    if eff_track2 is None and card is not None and card.pan:
        eff_track2 = from_hex(build_track2_emv(
            card.pan, (card.expiry or DEFAULT_EXPIRY)[:4],
            DEFAULT_SERVICE_CODE, DEFAULT_DISCRETIONARY,
        ))
    if eff_track2 is None:
        eff_track2 = DEFAULT_TRACK2

    return eff_aid, eff_track2, eff_pan


# ---------------------------------------------------------------------------
# Dispatcher: una tarjeta MSD de software, como `Transceiver`
# ---------------------------------------------------------------------------
def msd_send(
    card: "EmvCard | None" = None,
    *,
    aid: bytes | None = None,
    track2: bytes | None = None,
    pan: str | None = None,
    expiry: str | None = None,
    label: bytes = DEFAULT_LABEL,
    pdol: bytes = DEFAULT_PDOL,
    aip: bytes = DEFAULT_AIP_MSD,
    afl: bytes = DEFAULT_AFL,
    include_pan_tag: bool = False,
) -> Transceiver:
    """Arma un `Transceiver` que emula una tarjeta Visa **MSD** de software:
    responde el flujo `SELECT PPSE → SELECT AID → GPO → READ RECORD` con las
    cuatro respuestas canned, igual que hacía NFCopy con el PN532 en modo
    target — pero aquí solo con datos, sin hardware, para poder conducirlo con
    `core.emv` o probarlo en tests offline.

    `card` (un `EmvCard`) o los overrides explícitos (`aid`/`track2`/`pan`/
    `expiry`) sustituyen los valores Visa de NFCopy; `include_pan_tag` añade el
    tag 5A (PAN comprimido) al registro si se resolvió un PAN explícito.

    El despacho sigue el mismo criterio que el `if terminal == ...` de
    NFCopy, pero por CLA/INS (más robusto que comparar hex literal):
    SELECT (00 A4) decide PPSE vs AID por el DF name; GPO (80 A8) siempre
    responde el formato 80; READ RECORD (00 B2) siempre el registro. Cualquier
    otra cosa: 6D00 (INS no soportado); un SELECT con un DF name desconocido:
    6A82 (no encontrado).
    """
    eff_aid, eff_track2, eff_pan = _resolve_fields(card, aid, track2, pan, expiry)
    ppse = ppse_fci(eff_aid)
    selfci = aid_fci(eff_aid, label=label, pdol=pdol)
    gpo = gpo_msd(aip, afl)
    rec = record_msd(eff_track2, pan=eff_pan if include_pan_tag else None)

    def send(a) -> Response:
        b = a.to_bytes() if isinstance(a, APDU) else bytes(a)
        if len(b) < 4:
            return Response(b"", 0x6D, 0x00)
        cla, ins = b[0], b[1]
        if cla == CLA_ISO and ins == INS_SELECT:
            if PPSE in b:
                return Response(ppse, 0x90, 0x00)
            if eff_aid in b:
                return Response(selfci, 0x90, 0x00)
            return Response(b"", 0x6A, 0x82)
        if cla == CLA_PROP and ins == INS_GET_PROCESSING_OPTIONS:
            return Response(gpo, 0x90, 0x00)
        if cla == CLA_ISO and ins == INS_READ_RECORD:
            return Response(rec, 0x90, 0x00)
        return Response(b"", 0x6D, 0x00)

    return send
