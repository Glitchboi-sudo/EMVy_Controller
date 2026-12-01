"""Tests del protocolo de cable `vpcd` (`emvy.readers.vpcd`) y de cómo se
engancha a la cadena de relay (`core.relaychain.VpcdRelay`).

Todo offline: el framing/`handle_message` se prueba contra la tarjeta
simulada de `fakecard.py` sin ningún socket real, y `serve()`/`VpcdRelay`
contra un **socket falso** (mismo patrón que `tests/fakeserial.py` para el
serie del BomberCat) — vsmartcard/vpcd no está instalado en este entorno
(ver `docs/atrium/05-relay-mitm-y-hardware.md`, Fase 1); el extremo vivo
contra el driver de kernel de verdad lo valida el usuario en hardware.
"""
from __future__ import annotations

from fakecard import build_fake_card

from emvy.core import relaychain, relaygraph
from emvy.core.apdu import APDU
from emvy.readers import vpcd

PPSE_CMD = APDU(0x00, 0xA4, 0x04, 0x00, b"2PAY.SYS.DDF01", le=0x00).to_bytes()


# ---------------------------------------------------------------------------
# Protocolo puro: framing
# ---------------------------------------------------------------------------
def test_encode_decode_frame_roundtrip():
    payload = PPSE_CMD
    frame = vpcd.encode_frame(payload)
    assert frame[:2] == len(payload).to_bytes(2, "big")
    assert frame[2:] == payload
    assert vpcd.decode_frame(frame) == payload


def test_encode_frame_empty_payload():
    frame = vpcd.encode_frame(b"")
    assert frame == b"\x00\x00"
    assert vpcd.decode_frame(frame) == b""


def test_read_frame_pulls_exactly_n_bytes_regardless_of_chunking():
    # El prefijo y el payload llegan trozeados de forma arbitraria: read_frame
    # no debe asumir que cada recv() entrega una trama entera.
    frame = vpcd.encode_frame(bytes([vpcd.CTRL_GET_ATR]))
    chunks = [frame[:1], frame[1:2], frame[2:]]

    def recv(n: int) -> bytes:
        return chunks.pop(0) if chunks else b""

    assert vpcd.read_frame(recv) == bytes([vpcd.CTRL_GET_ATR])


def test_read_frame_returns_none_on_immediate_close():
    assert vpcd.read_frame(lambda n: b"") is None


def test_read_frame_returns_none_when_closed_mid_payload():
    # Solo llega el prefijo de longitud (declara 2 bytes de payload); la
    # conexión se cierra antes de mandar ni un byte de ese payload.
    header = (2).to_bytes(2, "big")
    chunks = [header]

    def recv(n: int) -> bytes:
        return chunks.pop(0) if chunks else b""

    assert vpcd.read_frame(recv) is None


# ---------------------------------------------------------------------------
# Protocolo puro: handle_message (bytes de control + C-APDU)
# ---------------------------------------------------------------------------
def test_handle_message_get_atr_returns_the_atr():
    send, _ = build_fake_card()
    atr = bytes.fromhex("3B6A00000000000000")
    out = vpcd.handle_message(bytes([vpcd.CTRL_GET_ATR]), send=send, atr=atr)
    assert out == atr


def test_handle_message_power_and_reset_have_no_reply():
    send, _ = build_fake_card()
    for ctrl in (vpcd.CTRL_POWER_ON, vpcd.CTRL_POWER_OFF, vpcd.CTRL_RESET):
        assert vpcd.handle_message(bytes([ctrl]), send=send, atr=vpcd.DEFAULT_ATR) is None


def test_handle_message_capdu_dispatches_to_send_and_builds_rapdu():
    send, _ = build_fake_card()
    out = vpcd.handle_message(PPSE_CMD, send=send, atr=vpcd.DEFAULT_ATR)

    expected = send(PPSE_CMD)
    assert out == expected.data + bytes([expected.sw1, expected.sw2])
    assert out[-2:] == b"\x90\x00"


# ---------------------------------------------------------------------------
# El bombeo: `serve()` contra un socket falso
# ---------------------------------------------------------------------------
class FakeSocket:
    """Socket falso: una cola de bytes de entrada (ya con el framing vpcd
    aplicado, concatenados en un único buffer como lo vería un socket real
    -- `recv()` no respeta los límites de trama de quien los escribió) y lo
    que `serve()` le escriba de vuelta, para poder revisarlo en el test."""

    def __init__(self, inbound_frames: list[bytes]):
        self._in = bytearray()
        for frame in inbound_frames:
            self._in.extend(frame)
        self.sent: list[bytes] = []
        self.closed = False

    def recv(self, n: int) -> bytes:
        if not self._in:
            return b""
        chunk = bytes(self._in[:n])
        del self._in[:n]
        return chunk

    def sendall(self, data: bytes) -> None:
        self.sent.append(bytes(data))

    def close(self) -> None:
        self.closed = True


def test_serve_replies_atr_then_rapdu_and_stops_cleanly():
    send, _ = build_fake_card()
    sock = FakeSocket(
        [
            vpcd.encode_frame(bytes([vpcd.CTRL_GET_ATR])),
            vpcd.encode_frame(PPSE_CMD),
        ]
    )

    events: list[tuple[bytes, bytes | None]] = []
    done = {"stop": False}

    def on_event(payload_in, out):
        events.append((payload_in, out))
        if len(events) >= 2:
            done["stop"] = True

    vpcd.serve(
        send,
        connect=lambda host, port: sock,
        atr=vpcd.DEFAULT_ATR,
        on_event=on_event,
        stop=lambda: done["stop"],
    )

    assert sock.closed
    assert len(sock.sent) == 2
    assert vpcd.decode_frame(sock.sent[0]) == vpcd.DEFAULT_ATR

    expected = send(PPSE_CMD)
    assert vpcd.decode_frame(sock.sent[1]) == (
        expected.data + bytes([expected.sw1, expected.sw2])
    )
    assert len(events) == 2


def test_serve_stops_cleanly_when_the_connection_closes():
    send, _ = build_fake_card()
    sock = FakeSocket([vpcd.encode_frame(bytes([vpcd.CTRL_GET_ATR]))])

    vpcd.serve(send, connect=lambda host, port: sock, atr=vpcd.DEFAULT_ATR)

    assert sock.closed
    assert len(sock.sent) == 1  # el ATR; después read_frame() dio None y paró


# ---------------------------------------------------------------------------
# Relay a través de la cadena: VpcdRelay.drive() con una mutación de por medio
# ---------------------------------------------------------------------------
def test_relay_node_is_in_the_catalogue_and_wires_into_run_graph():
    """`relay` existe en el catálogo (`core.relaynodes`) con un único puerto
    `card` requester -- como `probe` -- y `run_graph`/`_build_terminal` lo
    reconocen (sin esto, construir un `VpcdRelay` desde un grafo lanzaría
    `RelayError`, el mismo camino que el resto de tipos de nodo)."""
    from emvy.core import relaynodes

    spec = relaynodes.require("relay")
    assert spec.node_class == "terminal"
    assert [p.id for p in spec.ports] == ["card"]
    assert spec.ports[0].role == "requester"

    node = relaygraph.Node(id="relay1", type="relay", config={"host": "127.0.0.1", "port": 1234})
    built = relaychain._build_terminal(node)
    assert isinstance(built, relaychain.VpcdRelay)
    assert built.host == "127.0.0.1"
    assert built.port == 1234


def test_vpcd_relay_direct_drive_relays_apdu_through_mutation_chain():
    """Prueba `VpcdRelay.drive()` directamente sobre un `Chain` ya montado
    (sin pasar por `run_graph`/el socket real de vpcd), para que el efecto de
    la mutación sea observable byte a byte en lo que `serve()` escribe de
    vuelta."""
    send, _ = build_fake_card()

    # Transform de prueba: fuerza el byte de "formato PPSE" (tag 87, valor
    # 01) a FF en la respuesta -- visible en los bytes crudos sin tener que
    # decodificar TLV.
    class _ForceByte:
        def on_command(self, command: bytes) -> bytes:
            return command

        def on_response(self, command: bytes, response: bytes) -> bytes:
            return response.replace(b"\x87\x01\x01", b"\x87\x01\xff")

    chain = relaychain.Chain(send, [("force", _ForceByte())])

    sock = FakeSocket([vpcd.encode_frame(PPSE_CMD)])
    relay = relaychain.VpcdRelay({"connect": lambda host, port: sock})

    stop_flag = {"stop": False}
    relay.drive(chain, lambda: stop_flag["stop"])

    assert sock.closed
    assert len(sock.sent) == 1
    out_payload = vpcd.decode_frame(sock.sent[0])

    # Lo que de verdad contestó fakecard, sin mutar, para comparar.
    raw = send(PPSE_CMD)
    raw_bytes = raw.data + bytes([raw.sw1, raw.sw2])

    assert out_payload != raw_bytes
    assert b"\x87\x01\xff" in out_payload
    assert b"\x87\x01\x01" in raw_bytes
    assert relay._exchanges == 1
