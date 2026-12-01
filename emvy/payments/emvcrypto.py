"""Criptografía EMV Book 2: derivación de claves (IMK→UDK→SK) y verificación
de criptogramas (ARQC) + ARPC método 1.

Puro salvo la dependencia de cripto (pycryptodome, vía `core.gp.crypto` —
mismas primitivas DES/3DES que usa el Secure Channel de GlobalPlatform; no
se reimplementa DES aquí).

**SOLO PARA LABORATORIO.** Una IMK (Issuer Master Key) es, en producción, uno
de los secretos más sensibles de un emisor; este módulo existe para que un
laboratorio con **sus propias claves de prueba** pueda pasar de "indicios de
replay" (`payments.cryptogram`) a "este ARQC capturado sí/no verifica contra
esta IMK". Nunca se debe **loguear ni devolver la IMK ni la SK derivada** en
texto — las funciones de este módulo no lo hacen; `verify_card` solo expone
un *fingerprint* (hash truncado) de la SK para poder correlacionar sin
exponerla.

Resolución de la IMK (`resolve_imk`): precedencia `--imk-file` → `$HOST_IMK`
→ `--imk` (hex). La CLI (fuera de este módulo) decide cómo pasar cada uno.

Referencias: EMV Book 2 (Security and Key Management) v4.3, Anexo A1 —
A1.3 "Session Key Derivation" (método común por ATC) y A1.4 "ICC Master Key
derivation" (Opción A, PAN ≤ 16 dígitos). El MAC del criptograma es
ISO/IEC 9797-1 Algoritmo 3 (retail MAC) con padding método 2 (0x80 + ceros),
la convención que usa EMVCo para el Application Cryptogram — se reutiliza
`core.gp.crypto.des_retail_mac` tal cual (no se reimplementa).
"""
from __future__ import annotations

import os
from hashlib import sha256
from typing import Mapping

from ..core.gp.crypto import des3_cbc_encrypt, des_retail_mac, xor
from .emvcard import EmvCard

# Orden CDOL1 "por defecto" asumido por `arqc_data_from_tags` — ver su
# docstring para la justificación y los límites de este supuesto.
_DEFAULT_CDOL1_ORDER = (
    "9F02", "9F03", "9F1A", "95", "5F2A", "9A", "9C", "9F37", "82", "9F36", "9F10",
)


# --- utilidades internas ----------------------------------------------------
def _tdes_block(key: bytes, data: bytes) -> bytes:
    """Cifra un bloque de 8 bytes con 3DES(`key`) reutilizando
    `des3_cbc_encrypt` (CBC con IV=0 sobre un único bloque == ECB).

    Si `key` es una clave 'degenerada' de laboratorio (las dos mitades de 8
    bytes iguales — p. ej. la clásica clave de prueba FIPS repetida dos
    veces), pycryptodome rechaza el 3DES por 'degenera a DES simple'; en ese
    caso se usa DES simple directamente con la primera mitad, que es
    matemáticamente equivalente (y es justo el caso frecuente con claves de
    prueba de laboratorio, de ahí el porqué de este atajo)."""
    try:
        return des3_cbc_encrypt(key, data)
    except ValueError:
        from Crypto.Cipher import DES
        return DES.new(key[:8], DES.MODE_ECB).encrypt(data)


def _digits(s: str | None) -> str:
    return "".join(c for c in (s or "") if c.isdigit())


# --- derivación de claves (Book 2, Anexo A1.4 / A1.3) -----------------------
def derive_udk(imk: bytes, pan: str, psn: str = "00") -> bytes:
    """IMK → UDK (ICC Master/Unique Derived Key) por PAN||PSN, **Opción A**
    (EMV Book 2 Anexo A1.4, PAN de hasta 16 dígitos).

    1. Concatena los dígitos de `pan` y `psn` (2 dígitos; '00' si no hay
       PSN) y toma los **16 dígitos más a la derecha**, rellenando con
       ceros a la izquierda si el resultado tiene menos de 16 — llama a
       esto `A` (8 bytes BCD).
    2. Mitad izquierda de la UDK = 3DES(`imk`, `A`).
    3. Mitad derecha = 3DES(`imk`, complemento a 1 bit a bit de `A` — XOR
       con FF×8).

    `imk` debe ser una clave 3DES de 16 o 24 bytes (ver `_des3_key`)."""
    combined = (_digits(pan) + (_digits(psn) or "00"))[-16:].zfill(16)
    a = bytes.fromhex(combined)
    a_bar = xor(a, b"\xFF" * 8)
    return _tdes_block(imk, a) + _tdes_block(imk, a_bar)


def derive_session_key(udk: bytes, atc: bytes) -> bytes:
    """UDK → SK (Session Key) por ATC — **Common Session Key Derivation**
    (EMV Book 2 Anexo A1.3), el método que comparten la mayoría de
    implementaciones (Visa/Mastercard "Option 1").

    Diversificación: `R = ATC(2) || F0 || 00×5` para la mitad izquierda de
    la SK, `R = ATC(2) || 0F || 00×5` para la derecha; cada mitad se cifra
    con 3DES(`udk`)."""
    if len(atc) != 2:
        raise ValueError(f"ATC debe ser de 2 bytes, no {len(atc)}")
    r_left = atc + b"\xF0" + b"\x00" * 5
    r_right = atc + b"\x0F" + b"\x00" * 5
    return _tdes_block(udk, r_left) + _tdes_block(udk, r_right)


# --- ARQC / ARPC -------------------------------------------------------------
def arqc_data_from_tags(tags: Mapping[str, str]) -> bytes:
    """Ensambla el bloque de datos de transacción para el MAC del ARQC, en
    el **orden EMV por defecto**:
    ``9F02 9F03 9F1A 95 5F2A 9A 9C 9F37 82(AIP) 9F36(ATC) 9F10(IAD)``.

    `tags` es un `dict` tag-hex → valor-hex (como los que produce
    `core.tlv`/`EmvCard.extra`); los tags ausentes se omiten (no se rellenan
    con ceros) — el resultado solo tiene sentido si están todos los que la
    tarjeta realmente usó.

    **SUPUESTO (importante):** éste es el orden de CDOL1 por defecto que usan
    la mayoría de perfiles de terminal Visa/Mastercard de prueba (incluido
    `core.emv.default_terminal_profile`), con los campos de datos dinámicos
    de la tarjeta (AIP/ATC/IAD) añadidos al final tal como indica el Anexo
    A1.3 ("ICC Dynamic Data", generados por la tarjeta, no por el terminal).
    Una tarjeta real declara su **propio** CDOL1 (tag 8C) con su propio
    orden y posiblemente otros tags (9F35, 9F34, 9F1E...) — si el CDOL1
    capturado difiere de este orden por defecto, hay que ensamblar `data` a
    mano (en el orden exacto del CDOL1 de esa tarjeta) en vez de usar este
    helper. No soporta variantes Amex/JCB con CDOL distinto."""
    parts = []
    for tag in _DEFAULT_CDOL1_ORDER:
        v = tags.get(tag)
        if v:
            parts.append(bytes.fromhex(v))
    return b"".join(parts)


def compute_arqc(sk: bytes, data: bytes) -> bytes:
    """ARQC = MAC ISO/IEC 9797-1 Algoritmo 3 (retail MAC, padding método 2)
    de `data` con la clave de sesión `sk` — igual que calcula la tarjeta en
    GENERATE AC. Reutiliza `core.gp.crypto.des_retail_mac` (no se
    reimplementa DES). Devuelve 8 bytes."""
    return des_retail_mac(sk, data)


def verify_arqc(imk: bytes, pan: str, psn: str, atc: bytes, arqc: bytes,
                 data: bytes) -> bool:
    """Deriva UDK→SK a partir de `imk`/`pan`/`psn`/`atc` y comprueba si el
    MAC calculado sobre `data` coincide con `arqc`. `True` ⇒ el criptograma
    es consistente con esta IMK de laboratorio (no demuestra que sea la IMK
    *real* del emisor, solo que el cálculo cuadra con la que se le dio)."""
    udk = derive_udk(imk, pan, psn)
    sk = derive_session_key(udk, atc)
    return compute_arqc(sk, data) == arqc


def compute_arpc(sk: bytes, arqc: bytes, arc: bytes) -> bytes:
    """ARPC **método 1** (EMV Book 2 Anexo A2): cifra con 3DES(`sk`) el XOR
    de `arqc` (8 bytes) con el Authorisation Response Code `arc` (2 bytes
    habitualmente) alineado a la derecha y rellenado con ceros a la
    izquierda hasta 8 bytes."""
    if len(arqc) != 8:
        raise ValueError("ARQC debe ser de 8 bytes")
    if len(arc) > 8:
        raise ValueError("ARC de más de 8 bytes")
    padded_arc = arc.rjust(8, b"\x00")
    return _tdes_block(sk, xor(arqc, padded_arc))


# --- fachada sobre EmvCard ----------------------------------------------------
def _sk_fingerprint(sk: bytes) -> str:
    """Huella NO reversible de la SK derivada (SHA-256 truncado a 8 bytes):
    sirve para correlacionar 'misma SK' entre llamadas sin exponer la
    clave. Nunca devuelvas/loguees `sk` en crudo."""
    return sha256(sk).hexdigest()[:16]


def verify_card(card: EmvCard, imk: bytes, *, psn: str = "00",
                 data: bytes | None = None, arc: bytes | None = None) -> dict:
    """Verifica el ARQC de una captura `EmvCard` contra `imk` (clave de
    laboratorio).

    Si `data` no se da explícitamente (los bytes exactos enviados a
    GENERATE AC, p. ej. recuperados de un `sessionlog`), se intenta
    reconstruir con `arqc_data_from_tags` a partir de los campos
    disponibles en `card` (asumiendo el orden CDOL1 por defecto — ver su
    docstring); si faltan campos, el resultado lo indica en `notes` y
    `verified` queda en `False`.

    Devuelve un `dict` con `verified: bool`, `sk_fingerprint` (hash, nunca
    la clave), `pan`/`atc` (identificadores no sensibles) y `notes` — **la
    IMK y la SK derivada nunca aparecen** en el resultado."""
    notes: list[str] = []
    pan = card.pan_digits
    atc = card.raw("atc")
    arqc = card.raw("arqc")

    if not pan:
        notes.append("falta PAN en la captura")
    if len(atc) != 2:
        notes.append("falta ATC (2 bytes) en la captura")
    if len(arqc) != 8:
        notes.append("falta ARQC (8 bytes) en la captura")
    if notes:
        return {"verified": False, "pan": pan, "atc": card.atc, "notes": notes}

    if data is None:
        tags = dict(card.extra)
        tags.setdefault("82", card.aip)
        tags.setdefault("9F36", card.atc)
        tags.setdefault("9F10", card.iad)
        tags.setdefault("9F37", card.un)
        if card.txn_date:
            tags.setdefault("9A", card.txn_date)
        data = arqc_data_from_tags(tags)
        missing = [t for t in _DEFAULT_CDOL1_ORDER if not tags.get(t)]
        if missing:
            notes.append(
                "data CDOL1 reconstruida de forma parcial (orden por defecto); "
                f"faltan tags: {', '.join(missing)}"
            )

    udk = derive_udk(imk, pan, psn)
    sk = derive_session_key(udk, atc)
    verified = compute_arqc(sk, data) == arqc

    result = {
        "verified": verified,
        "pan": pan,
        "atc": card.atc,
        "sk_fingerprint": _sk_fingerprint(sk),
        "notes": notes,
    }
    if arc is not None:
        result["arpc"] = compute_arpc(sk, arqc, arc).hex().upper()
    return result


# --- resolución de la IMK ------------------------------------------------------
def resolve_imk(imk_file: str | None, imk_hex: str | None) -> bytes:
    """Resuelve la IMK con precedencia **`imk_file` → `$HOST_IMK` →
    `imk_hex`**. Lanza `ValueError` si ninguna fuente está disponible.
    Nunca loguea el valor resuelto (solo lo devuelve en bytes al llamador)."""
    if imk_file:
        with open(imk_file, "r", encoding="utf-8") as f:
            raw = f.read().strip()
        return bytes.fromhex(raw)
    env = os.environ.get("HOST_IMK")
    if env:
        return bytes.fromhex(env.strip())
    if imk_hex:
        return bytes.fromhex(imk_hex.strip())
    raise ValueError(
        "No se encontró IMK: pasa --imk-file, define $HOST_IMK o pasa --imk"
    )


# --- autoprueba ----------------------------------------------------------------
def selftest() -> dict:
    """Autoprueba de la derivación Book 2 + ARQC/ARPC.

    **Qué valida:** un *round-trip* autoconsistente de todo el flujo —
    IMK→UDK→SK (con una IMK/PAN/PSN/ATC de ejemplo), ARQC sobre un bloque de
    datos de ejemplo, `verify_arqc` aceptando el ARQC correcto y
    rechazándolo si se altera el ATC o los datos, y ARPC método 1 — más la
    forma estructural de cada paso (longitudes de clave/bloque de 8/16
    bytes) frente a la fórmula documentada en EMV Book 2 Anexo A1.3
    (Session Key) y A1.4 Opción A (UDK).

    **Qué NO valida (pendiente):** no se pudo anclar este cálculo contra un
    vector de prueba **publicado por terceros** de forma fiable — las
    fuentes en línea consultadas para intentarlo (calculadoras EMV
    públicas) dieron valores **inconsistentes entre sí para la misma
    entrada** (dos consultas de la misma página reportaron una 'Session
    Key' distinta para el mismo par IMK/ATC), así que no sirven como ancla
    de confianza; de ahí que esta autoprueba sea de **consistencia interna
    del algoritmo** (round-trip), no de bit-exactitud contra un tercero.
    Tampoco valida: variantes de derivación específicas de esquema (p. ej.
    Opción B de PAN largo con SHA-1, o esquemas de derivación propietarios
    de Visa/Mastercard/Amex distintos del método común), órdenes de CDOL1
    no estándar (ver `arqc_data_from_tags`), ni ARPC método 2.
    """
    imk = bytes.fromhex("0123456789ABCDEF0123456789ABCDEF")
    pan, psn = "4321987654321098", "01"
    atc = bytes.fromhex("0001")
    data = bytes.fromhex(
        "0000000010000000000000000710000000000007101302050030901B6A"
        "3C00000103A4A082"
    )

    udk = derive_udk(imk, pan, psn)
    sk = derive_session_key(udk, atc)
    arqc = compute_arqc(sk, data)

    roundtrip_ok = verify_arqc(imk, pan, psn, atc, arqc, data)
    tampered_atc_rejected = not verify_arqc(
        imk, pan, psn, bytes.fromhex("0002"), arqc, data)
    tampered_data_rejected = not verify_arqc(
        imk, pan, psn, atc, arqc, data + b"\x00")
    arpc = compute_arpc(sk, arqc, bytes.fromhex("3030"))

    checks = {
        "udk_len_16": len(udk) == 16,
        "sk_len_16": len(sk) == 16,
        "arqc_len_8": len(arqc) == 8,
        "arpc_len_8": len(arpc) == 8,
        "roundtrip_verifies": roundtrip_ok,
        "tampered_atc_rejected": tampered_atc_rejected,
        "tampered_data_rejected": tampered_data_rejected,
    }
    return {
        "ok": all(checks.values()),
        "checks": checks,
        "anchored_to_published_vector": False,
        "note": (
            "round-trip autoconsistente (IMK->UDK->SK->ARQC->verify + ARPC); "
            "sin vector de terceros confirmado como fiable en esta sesión "
            "(ver docstring de selftest())"
        ),
    }
