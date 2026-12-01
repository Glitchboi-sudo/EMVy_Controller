"""Tests de `emvy.readers.remote`: TLS pareado real sobre loopback (127.0.0.1).

Usa `tests/fakecard.py` como la tarjeta "real" del lado servidor. Cada test
arranca `serve()` en un hilo daemon sobre un puerto libre elegido de
antemano, conecta (o intenta conectar) con `connect()`, y siempre da `stop`
y cierra los sockets para que el hilo termine solo — nada de hangs.
"""
from __future__ import annotations

import dataclasses
import socket
import threading
import time

import pytest

pytest.importorskip("cryptography")

from emvy.readers import remote, securelink
from tests.fakecard import AID, build_fake_card


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _run_server(send, identity, port, stop_event, **kwargs):
    thread = threading.Thread(
        target=remote.serve,
        kwargs=dict(
            send=send,
            identity=identity,
            host="127.0.0.1",
            port=port,
            stop=stop_event.is_set,
            **kwargs,
        ),
        daemon=True,
    )
    thread.start()
    return thread


def test_connect_transmits_select_ppse_through_proxy():
    send, _state = build_fake_card()
    identity = securelink.make_identity()
    port = _free_port()
    stop = threading.Event()
    thread = _run_server(send, identity, port, stop)
    time.sleep(0.1)  # dale tiempo al accept() a estar escuchando

    pairing = securelink.pairing_string(identity, "127.0.0.1", port)
    client_send = remote.connect(pairing, timeout=5.0)
    try:
        # SELECT PPSE, tal y como lo construye core.emv.discover_applications
        select_ppse = bytes.fromhex("00A404000E") + b"2PAY.SYS.DDF01"
        resp = client_send(select_ppse)
        assert resp.ok
        assert b"2PAY.SYS.DDF01" in resp.data

        select_aid = bytes.fromhex("00A4040007") + bytes.fromhex(AID)
        resp2 = client_send(select_aid)
        assert resp2.ok
    finally:
        client_send.close()
        stop.set()
        thread.join(timeout=5.0)
    assert not thread.is_alive()


def test_wrong_token_is_rejected_without_card_access():
    send, state = build_fake_card()
    identity = securelink.make_identity()
    port = _free_port()
    stop = threading.Event()
    thread = _run_server(send, identity, port, stop)
    time.sleep(0.1)

    pairing = securelink.parse_pairing(securelink.pairing_string(identity, "127.0.0.1", port))
    # Pairing válido salvo por un token equivocado.
    bad_pairing = dataclasses.replace(pairing, token=b"\x00" * len(pairing.token))

    with pytest.raises(remote.RemoteLinkError):
        remote.connect(bad_pairing, timeout=5.0)

    stop.set()
    thread.join(timeout=5.0)
    assert not thread.is_alive()
    # La tarjeta nunca debió ver un GPO (ninguna APDU llegó a `send`).
    assert state["gpo_pdol"] is None


def test_wrong_fingerprint_aborts_client_before_token():
    send, state = build_fake_card()
    identity = securelink.make_identity()
    port = _free_port()
    stop = threading.Event()
    thread = _run_server(send, identity, port, stop)
    time.sleep(0.1)

    pairing = securelink.parse_pairing(securelink.pairing_string(identity, "127.0.0.1", port))
    bad_fp = "ff" * 32
    bad_pairing = dataclasses.replace(pairing, fp=bad_fp)

    with pytest.raises(remote.RemoteLinkError, match="huella"):
        remote.connect(bad_pairing, timeout=5.0)

    stop.set()
    thread.join(timeout=5.0)
    assert not thread.is_alive()
    assert state["gpo_pdol"] is None


def test_refuse_insecure_bind_propagates_from_serve():
    send, _state = build_fake_card()
    identity = securelink.make_identity()
    with pytest.raises(securelink.SecureLinkError):
        remote.serve(send, identity, host="0.0.0.0", port=_free_port(), secure=False)


def test_handle_apdu_frame_is_pure_and_testable_without_sockets():
    send, _state = build_fake_card()
    select_ppse = bytes.fromhex("00A404000E") + b"2PAY.SYS.DDF01"
    out = remote.handle_apdu_frame(select_ppse, send=send)
    assert out[-2:] == b"\x90\x00"
    assert b"2PAY.SYS.DDF01" in out[:-2]
