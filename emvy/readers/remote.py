"""Proxy remoto de tarjeta: expone un `Transceiver` real por TLS pareado.

Caso de uso (`docs/atrium/05-relay-mitm-y-hardware.md`, Fase 3): la tarjeta
real está en una máquina junto a su lector PC/SC; el terminal/POS a probar
está en otra (p.ej. en sitio del cliente). `serve()` corre junto al lector y
reenvía cada APDU que le llega a la tarjeta real; `connect()` abre el otro
extremo y devuelve un `Transceiver` que, de cara a quien lo use, es
indistinguible de un lector local — toda la lógica EMV de `core.emv` funciona
igual encima.

Reusa el framing de `readers.vpcd` (prefijo de longitud de 2 bytes BE) para
portar cada C-APDU/R-APDU **dentro** del túnel TLS ya autenticado, y
`readers.securelink` para la identidad, el pinning de huella SHA-256 y el
token de pairing comparado en tiempo constante.

Protocolo de aplicación (encima de TLS, antes de los frames de `vpcd`):
  1. El cliente conecta y hace el handshake TLS; **antes de nada más** fija el
     pin de huella del certificado del servidor contra el pairing (aborta si
     no coincide: posible MITM).
  2. El cliente manda el **token**: 1 byte de longitud + los bytes del token.
  3. El servidor lo compara en tiempo constante y responde 1 byte:
     `TOKEN_OK` (0x01) o `TOKEN_REJECT` (0x00) — y cierra si fue rechazo.
  4. A partir de ahí, cada C-APDU/R-APDU viaja con el framing de `vpcd`.

`serve()` atiende **un único** cliente pareado y termina cuando se desconecta
o `stop()` se vuelve verdadero; para servir engagements largos, el llamador lo
corre en un bucle/hilo propio si quiere reintentar tras cada desconexión.
"""
from __future__ import annotations

import hashlib
import socket
import ssl
from typing import Callable

from ..core.apdu import APDU, Response, Transceiver
from .securelink import (
    Identity,
    Pairing,
    check_token,
    client_ssl_context,
    parse_pairing,
    refuse_insecure_bind,
    server_ssl_context,
)
from .vpcd import encode_frame, read_frame

#: Byte de respuesta del servidor tras validar el token.
TOKEN_OK = b"\x01"
TOKEN_REJECT = b"\x00"

#: Puerto por defecto del proxy remoto (el mismo que usa atrium).
DEFAULT_PORT = 7654

#: Tiempo de espera (segundos) para completar handshake TLS + intercambio de
#: token antes de dar por perdida la conexión entrante.
HANDSHAKE_TIMEOUT = 10.0


class RemoteLinkError(RuntimeError):
    """Error del proxy remoto: token rechazado, huella no coincide, conexión
    cerrada a media operación, etc."""


# ---------------------------------------------------------------------------
# Envoltura del token (no confundir con el framing de vpcd para los APDU)
# ---------------------------------------------------------------------------
def _recv_exact(recv: Callable[[int], bytes], n: int) -> bytes | None:
    buf = bytearray()
    while len(buf) < n:
        chunk = recv(n - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


def _send_token(sock, token: bytes) -> None:
    if len(token) > 0xFF:
        raise RemoteLinkError("token demasiado largo para este framing (máx 255 bytes)")
    sock.sendall(bytes([len(token)]) + token)


def _recv_token(recv: Callable[[int], bytes]) -> bytes | None:
    header = _recv_exact(recv, 1)
    if header is None:
        return None
    length = header[0]
    if length == 0:
        return b""
    return _recv_exact(recv, length)


# ---------------------------------------------------------------------------
# El manejo de un APDU: pequeño y puro salvo por `send`, testeable sin red
# ---------------------------------------------------------------------------
def handle_apdu_frame(payload: bytes, *, send: Transceiver) -> bytes:
    """Traduce un C-APDU crudo (ya sin el framing de `vpcd`) en el payload de
    respuesta (`data + SW1 + SW2`) a enviar de vuelta por el túnel."""
    response = send(bytes(payload))
    return response.data + bytes([response.sw1 & 0xFF, response.sw2 & 0xFF])


# ---------------------------------------------------------------------------
# Servidor: junto al lector real
# ---------------------------------------------------------------------------
def serve(
    send: Transceiver,
    identity: Identity,
    *,
    host: str = "127.0.0.1",
    port: int = DEFAULT_PORT,
    secure: bool = False,
    on_event: Callable[[bytes, bytes], None] | None = None,
    stop: Callable[[], bool] | None = None,
) -> None:
    """Sirve `send` (la tarjeta real) a **un** cliente remoto pareado.

    Niega bindear fuera de loopback salvo `secure=True`
    (`securelink.refuse_insecure_bind`). Acepta una conexión (con polling de
    `stop()` mientras no hay cliente, cada 0.5 s), hace el handshake TLS,
    exige el token correcto en tiempo constante y, si coincide, reenvía cada
    C-APDU recibido (framing de `vpcd`) a `send` hasta que el cliente cierre
    o `stop()` sea verdadero entre tramas. `on_event(payload_in, out)`, si se
    da, se invoca por cada intercambio de forma no bloqueante (un listener
    que falle no tumba el proxy).
    """
    refuse_insecure_bind(host, secure)
    should_stop = stop or (lambda: False)
    ctx = server_ssl_context(identity)

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        srv.bind((host, port))
        srv.listen(1)
        srv.settimeout(0.5)
        conn = None
        while not should_stop():
            try:
                conn, _addr = srv.accept()
                break
            except socket.timeout:
                continue
    finally:
        try:
            srv.close()
        except Exception:
            pass

    if conn is None:
        return

    try:
        tls = ctx.wrap_socket(conn, server_side=True)
    except ssl.SSLError:
        try:
            conn.close()
        except Exception:
            pass
        return

    try:
        tls.settimeout(HANDSHAKE_TIMEOUT)
        try:
            received = _recv_token(tls.recv)
        except OSError:
            # El cliente cortó a media negociación (p.ej. abortó por un
            # pinning fallido antes de mandar el token): tratarlo igual que
            # un token ausente, no como un fallo del proxy.
            received = None
        if received is None or not check_token(identity.token, received):
            try:
                tls.sendall(TOKEN_REJECT)
            except OSError:
                pass
            return
        tls.sendall(TOKEN_OK)
        tls.settimeout(None)

        while not should_stop():
            try:
                payload = read_frame(tls.recv)
            except OSError:
                # El cliente cortó a media trama: equivalente a un cierre
                # limpio desde el punto de vista del proxy.
                break
            if payload is None:
                break
            out = handle_apdu_frame(payload, send=send)
            try:
                tls.sendall(encode_frame(out))
            except OSError:
                break
            if on_event is not None:
                try:
                    on_event(payload, out)
                except Exception:  # noqa: BLE001 - un observador no debe tumbar el proxy
                    pass
    finally:
        try:
            tls.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Cliente: lado terminal/POS
# ---------------------------------------------------------------------------
def connect(pairing: "Pairing | str", *, timeout: float = 10.0) -> Transceiver:
    """Conecta al proxy remoto descrito por `pairing` (un `Pairing` ya
    decodificado, o el pairing string crudo `"emvy1:..."`).

    Fija el pin de huella del certificado del servidor **antes de mandar
    nada**: si no coincide con la del pairing, aborta (posible MITM). Manda
    el token y espera la confirmación del servidor. Devuelve un `Transceiver`
    que enmarca cada APDU hacia el proxy remoto y parsea la respuesta; el
    `Transceiver` devuelto expone además `.close()` para liberar el socket.
    """
    pair = parse_pairing(pairing) if isinstance(pairing, str) else pairing
    ctx = client_ssl_context()

    raw = socket.create_connection((pair.host, pair.port), timeout=timeout)
    try:
        tls = ctx.wrap_socket(raw)
    except Exception:
        try:
            raw.close()
        except Exception:
            pass
        raise

    try:
        der = tls.getpeercert(binary_form=True)
        if not der:
            raise RemoteLinkError("el servidor no presentó certificado TLS")
        actual_fp = hashlib.sha256(der).hexdigest()
        if actual_fp.lower() != pair.fp.lower():
            raise RemoteLinkError(
                "la huella (fingerprint) del servidor no coincide con el "
                "pairing — posible MITM; abortando conexión"
            )

        _send_token(tls, pair.token)
        ack = _recv_exact(tls.recv, 1)
        if ack != TOKEN_OK:
            raise RemoteLinkError("token de pairing rechazado por el servidor remoto")
    except Exception:
        try:
            tls.close()
        except Exception:
            pass
        raise

    def send(apdu: "APDU | bytes") -> Response:
        apdu_bytes = apdu.to_bytes() if isinstance(apdu, APDU) else bytes(apdu)
        tls.sendall(encode_frame(apdu_bytes))
        payload = read_frame(tls.recv)
        if payload is None:
            raise RemoteLinkError("el proxy remoto cerró la conexión")
        if len(payload) < 2:
            raise RemoteLinkError("respuesta remota demasiado corta (falta el status word)")
        return Response(payload[:-2], payload[-2], payload[-1])

    send.close = tls.close  # type: ignore[attr-defined]
    return send
