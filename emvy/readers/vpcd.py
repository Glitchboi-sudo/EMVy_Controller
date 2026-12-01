"""Protocolo de cable de `vpcd` (virtual smart card driver, vsmartcard).

`vpcd` es un módulo de kernel que presenta una tarjeta virtual al sistema vía
PC/SC: el SO la ve como un lector más. El lado "tarjeta" lo implementa
cualquier proceso de espacio de usuario que hable su protocolo de cable —
aquí, EMVy, reenviando cada APDU a una tarjeta real (o a la cadena de
transforms que la envuelve, ver `core.relaychain.VpcdRelay`).

**Dirección**: nuestra tarjeta virtual es el cliente TCP; `vpcd` escucha (por
defecto en el puerto 35963) y nosotros nos conectamos a él.

**Framing**: cada trama lleva un prefijo de longitud de **2 bytes
big-endian** seguido del payload.

**vpcd -> tarjeta** (lo que RECIBIMOS): si el payload mide 1 byte, es un byte
de **CONTROL** (`CTRL_POWER_OFF`/`CTRL_POWER_ON`/`CTRL_RESET`/`CTRL_GET_ATR`);
si mide más de 1 byte, es un **C-APDU** a procesar.

**tarjeta -> vpcd** (lo que ENVIAMOS): ante `CTRL_GET_ATR`, el ATR; ante un
C-APDU, el **R-APDU** (`data + SW1 + SW2`); ante power on/off/reset, **nada**
(vpcd pedirá el ATR después si lo necesita, con `CTRL_GET_ATR`).

Todo lo que decide una respuesta vive en funciones **puras**
(`encode_frame`/`decode_frame`/`read_frame`/`handle_message`), totalmente
testeables sin red; `serve()` es solo el pegamento de socket + el bucle, con
el propio socket inyectable (`connect`) para poder probarlo con un socket
falso (mismo patrón que `tests/fakeserial.py` para el serie del BomberCat).
"""
from __future__ import annotations

from typing import Callable

from ..core.apdu import Transceiver

# --- Bytes de CONTROL (vpcd -> tarjeta, payload de exactamente 1 byte) -----
CTRL_POWER_OFF = 0x00
CTRL_POWER_ON = 0x01
CTRL_RESET = 0x02
CTRL_GET_ATR = 0x04

#: ATR genérico (tarjeta de contacto ISO 7816, T=0, sin historical bytes) que
#: se usa si el nodo/llamador no da uno propio. Puramente de relleno: lo que
#: importa en un relay de verdad es el ATR de la tarjeta física detrás.
DEFAULT_ATR = bytes.fromhex("3B6A00000000000000")

#: Puerto por defecto donde escucha `vpcd` (según virtualsmartcard).
DEFAULT_PORT = 35963


# ---------------------------------------------------------------------------
# Protocolo puro: framing
# ---------------------------------------------------------------------------
def encode_frame(payload: bytes) -> bytes:
    """Antepone el prefijo de longitud de vpcd (2 bytes big-endian)."""
    payload = bytes(payload)
    if len(payload) > 0xFFFF:
        raise ValueError(
            f"payload demasiado largo para una trama vpcd: {len(payload)} bytes"
        )
    return len(payload).to_bytes(2, "big") + payload


def decode_frame(frame: bytes) -> bytes:
    """El payload de una trama **completa** (prefijo de longitud incluido).

    Para tests/depuración sobre bytes ya en memoria; `read_frame` es el
    equivalente para un transporte en vivo (lee exactamente lo que declara el
    prefijo, sin tener que acumular el buffer a mano).
    """
    frame = bytes(frame)
    if len(frame) < 2:
        raise ValueError("trama demasiado corta: falta el prefijo de longitud")
    length = int.from_bytes(frame[:2], "big")
    payload = frame[2:]
    if len(payload) != length:
        raise ValueError(
            f"longitud declarada ({length}) no coincide con el payload "
            f"recibido ({len(payload)} bytes)"
        )
    return payload


def read_frame(recv: Callable[[int], bytes]) -> bytes | None:
    """Lee una trama completa de un transporte en vivo.

    `recv` tiene la misma forma que `socket.socket.recv`: se le pide hasta
    `n` bytes y puede devolver menos (hay que seguir pidiendo) o `b""` (el
    otro lado cerró la conexión). Devuelve `None` si el stream se cierra
    antes de completar la trama (prefijo o payload) — tanto un cierre limpio
    entre tramas como un corte a medias se tratan igual: no hay trama que
    procesar.
    """
    header = _recv_exact(recv, 2)
    if header is None:
        return None
    length = int.from_bytes(header, "big")
    if length == 0:
        return b""
    payload = _recv_exact(recv, length)
    if payload is None:
        return None
    return payload


def _recv_exact(recv: Callable[[int], bytes], n: int) -> bytes | None:
    buf = bytearray()
    while len(buf) < n:
        chunk = recv(n - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


# ---------------------------------------------------------------------------
# Protocolo puro: un mensaje -> la respuesta a mandar (o nada)
# ---------------------------------------------------------------------------
def handle_message(
    payload: bytes, *, send: Transceiver, atr: bytes = DEFAULT_ATR
) -> bytes | None:
    """Traduce una trama entrante (ya sin su prefijo de longitud) en el
    payload de salida a enviar de vuelta, o `None` si esta trama no se
    contesta (power on/off/reset).

    Un payload de 1 byte es un byte de CONTROL; de lo contrario es un C-APDU
    que se reenvía tal cual a `send` — el `Transceiver` que de verdad habla
    con la tarjeta (real, o la cadena de transforms que la envuelve, ver
    `core.relaychain.Chain.transmit`) — y cuya respuesta (`data + SW1 + SW2`)
    es lo que vuelve.
    """
    payload = bytes(payload)
    if len(payload) == 1:
        if payload[0] == CTRL_GET_ATR:
            return bytes(atr)
        # Power on/off/reset: solo estado en el lado de vpcd; no hay trama de
        # respuesta — si necesita el ATR, lo pedirá después con GET_ATR.
        return None

    response = send(payload)
    return response.data + bytes([response.sw1 & 0xFF, response.sw2 & 0xFF])


# ---------------------------------------------------------------------------
# El bombeo: socket real (o inyectado) + el bucle
# ---------------------------------------------------------------------------
def _default_connect(host: str, port: int):
    import socket as _socket

    return _socket.create_connection((host, port))


def serve(
    send: Transceiver,
    *,
    host: str = "localhost",
    port: int = DEFAULT_PORT,
    atr: bytes = DEFAULT_ATR,
    on_event: Callable[[bytes, bytes | None], None] | None = None,
    stop: Callable[[], bool] | None = None,
    connect: Callable[[str, int], object] | None = None,
) -> None:
    """Bucle de relay: se conecta a `vpcd` como **cliente** y reenvía cada
    C-APDU a `send` hasta que `stop()` sea verdadero o la conexión se cierre.

    Pura glue de transporte — toda la decisión de protocolo vive en
    `handle_message`. `connect(host, port)` es inyectable (debe devolver algo
    con `.recv(n)`/`.sendall(b)`/`.close()`) para que los tests pasen un
    socket falso sin red real, igual que `tests/fakeserial.py` inyecta un
    serial falso para el backend BomberCat. `on_event(payload_in, out)` se
    invoca por cada intercambio si se da uno, de forma **no bloqueante** —
    un listener que falle no debe tumbar el relay (mismo principio que
    `relaychain.Chain._on_event`).
    """
    should_stop = stop or (lambda: False)
    opener = connect or _default_connect
    sock = opener(host, port)
    try:
        while not should_stop():
            payload = read_frame(sock.recv)
            if payload is None:
                break
            out = handle_message(payload, send=send, atr=atr)
            if out is not None:
                sock.sendall(encode_frame(out))
            if on_event is not None:
                try:
                    on_event(payload, out)
                except Exception:  # noqa: BLE001 - un observador no debe tumbar el relay
                    pass
    finally:
        try:
            sock.close()
        except Exception:
            pass
