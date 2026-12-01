"""Tests del motor `Chain` de cadenas de relay (P2 de docs/salmg/plexus.md).

Todo offline: el rig estrella `probe -> mutation -> capture` corre contra una
sesión grabada con la tarjeta simulada de `fakecard.py` (no contra un
`send` en vivo), así que no hace falta hardware ni tarjeta.
"""
from __future__ import annotations

from fakecard import AID, build_fake_card

from emvy.core import emv, relaychain, relaygraph
from emvy.core.apdu import APDU, Response
from emvy.core.hexutil import to_hex
from emvy.core.intercept import to_apdu
from emvy.core.relaychain import RelayError
from emvy.core.sessionlog import LogExchange, LogSession, session_to_json
from emvy.session.recorded import RecordedCard, RecordedCardError, from_capture_file


# ---------------------------------------------------------------------------
# Fixture: una sesión grabada real (contra fakecard) para servir de "capture"
# ---------------------------------------------------------------------------
def _record_fake_session(tmp_path):
    """Corre el flujo EMV estándar contra `fakecard` y graba cada intercambio,
    exactamente la secuencia que haría `Probe` en profundidad "standard"
    (discover sin fuerza bruta -> select -> GPO -> AFL). Guarda una
    `LogSession` tal y como la escribiría `SessionRecorder.save_all()`."""
    send, _state = build_fake_card()
    exchanges: list[LogExchange] = []

    def wrapped(command):
        resp = send(command)
        cmd = command if isinstance(command, APDU) else to_apdu(command)
        exchanges.append(LogExchange(cmd, resp, 0.0))
        return resp

    emv.discover(wrapped, brute=False)
    app = emv.select_application(wrapped, AID)
    _, app = emv.get_processing_options(wrapped, app)
    emv.read_afl_records(wrapped, app)

    session = LogSession(
        sid="fake0001",
        started="2024-01-01T00:00:00+00:00",
        closed=None,
        reader="fake",
        atr="",
        exchanges=tuple(exchanges),
    )
    path = tmp_path / "fake-session.json"
    path.write_text(session_to_json(session), encoding="utf-8")
    return path, exchanges


def _rig_graph(capture_path, *, mutation_config=None, depth="standard"):
    mutation_config = mutation_config or {}
    return relaygraph.Graph(
        name="rig",
        nodes=(
            relaygraph.Node(id="probe1", type="probe", config={"depth": depth}),
            relaygraph.Node(
                id="mut1", type="mutation", config={"playbook": mutation_config}
            ),
            relaygraph.Node(
                id="cap1",
                type="capture",
                config={"path": str(capture_path), "strict": True},
            ),
        ),
        edges=(
            relaygraph.Edge(
                id="e1",
                source=relaygraph.PortRef("probe1", "card"),
                target=relaygraph.PortRef("mut1", "terminal"),
            ),
            relaygraph.Edge(
                id="e2",
                source=relaygraph.PortRef("mut1", "card"),
                target=relaygraph.PortRef("cap1", "terminal"),
            ),
        ),
    )


# ---------------------------------------------------------------------------
# El rig insignia: probe -> mutation -> capture
# ---------------------------------------------------------------------------
def test_probe_drives_capture_through_mutation(tmp_path):
    capture_path, _ = _record_fake_session(tmp_path)

    new_name = to_hex(b"MUTATED NAME")
    mutation_config = {
        "response": [
            {"tag": "5F20", "mode": "replace", "value": new_name, "enabled": True},
        ],
    }
    graph = _rig_graph(capture_path, mutation_config=mutation_config)

    result = relaychain.run_graph(graph)

    assert result.graph_name == "rig"
    assert result.node_order == ("probe1", "mut1", "cap1")
    assert not any(p.blocking for p in result.warnings)

    # La sonda sí encontró y seleccionó la app de la captura.
    assert any("MASTERCARD" in line or AID in line for line in result.summary)

    # La mutación reescribió 5F20 en la respuesta de READ RECORD, y eso es
    # visible en la traza: el nodo aparece en mutated_by y el nombre nuevo
    # está en los bytes de la respuesta que vio la terminal.
    record_exchanges = [ex for ex in result.exchanges if ex.command.ins == 0xB2]
    assert record_exchanges, "no se grabó ningún READ RECORD en la traza"
    mutated = [ex for ex in record_exchanges if "mut1" in ex.mutated_by]
    assert mutated, "la mutación no aparece marcada en mutated_by"
    assert any(b"MUTATED NAME" in ex.response.data for ex in mutated)

    # Los demás intercambios (los que no tocan 5F20) no deben marcarse como
    # mutados por el nodo de mutación.
    untouched = [ex for ex in result.exchanges if ex.command.ins != 0xB2]
    assert untouched and all("mut1" not in ex.mutated_by for ex in untouched)


def test_run_graph_refuses_invalid_graph():
    # Una arista entre dos puertos "requester" (mismo rol) es inválida —
    # `relaygraph.validate()` la rechaza con un Problem de error, y
    # `run_graph` debe negarse ANTES de montar un solo nodo.
    graph = relaygraph.Graph(
        name="broken",
        nodes=(
            relaygraph.Node(id="probe1", type="probe"),
            relaygraph.Node(id="cap1", type="capture", config={"path": "no-existe.json"}),
        ),
        edges=(
            relaygraph.Edge(
                id="e1",
                source=relaygraph.PortRef("probe1", "card"),
                target=relaygraph.PortRef("cap1", "card"),
            ),
        ),
    )
    try:
        relaychain.run_graph(graph)
    except RelayError:
        pass
    else:
        raise AssertionError("run_graph() debería haberse negado a correr un grafo inválido")


def test_run_graph_rejects_unwired_graph_before_touching_disk():
    """Un grafo con un único nodo `probe` sin nada cableado detrás (requester
    sin cablear) es un error de validación — `run_graph` no debe siquiera
    intentar abrir el fichero de captura (que aquí ni existe)."""
    graph = relaygraph.Graph(
        name="lonely-probe",
        nodes=(relaygraph.Node(id="probe1", type="probe"),),
    )
    try:
        relaychain.run_graph(graph)
    except RelayError:
        pass
    else:
        raise AssertionError("un grafo con un requester sin cablear debería rechazarse")


# ---------------------------------------------------------------------------
# Orden de bracketing: outward-in en el comando, inward-out en la respuesta
# ---------------------------------------------------------------------------
class _TagTransform:
    """Transform de prueba: añade `tag` al final del comando y al principio
    de la respuesta, para que el orden de paso sea observable en los bytes."""

    def __init__(self, tag: bytes):
        self.tag = tag

    def on_command(self, command: bytes) -> bytes:
        return command + self.tag

    def on_response(self, command: bytes, response: bytes) -> bytes:
        return self.tag + response


def test_chain_brackets_command_outward_in_and_response_inward_out():
    seen_by_card: list[bytes] = []

    def card_send(command):
        seen_by_card.append(bytes(command))
        # SW 9000, sin datos — basta con que la cadena tenga 2 bytes al final.
        return Response(b"", 0x90, 0x00)

    outer = _TagTransform(b"\xaa")
    inner = _TagTransform(b"\xbb")
    chain = relaychain.Chain(card_send, [("outer", outer), ("inner", inner)])

    base = APDU(0x00, 0xB0, 0x00, 0x00).to_bytes()
    response = chain.transmit(base)

    # Comando: fuera->dentro, "outer" corre primero y "inner" segundo, así que
    # la tarjeta ve <comando><AA><BB>.
    assert seen_by_card == [base + b"\xaa" + b"\xbb"]

    # Respuesta: dentro->fuera, "inner" corre primero y "outer" segundo, así
    # que lo que sale al final lleva <outer><inner><SW> por delante.
    expected = b"\xaa" + b"\xbb" + bytes([0x90, 0x00])
    assert response.data + bytes([response.sw1, response.sw2]) == expected

    trace = chain.exchanges[0]
    assert trace.mutated_by == ("outer", "inner")


# ---------------------------------------------------------------------------
# `session.recorded`: emparejamiento por capas
# ---------------------------------------------------------------------------
def _exchange(cla, ins, p1, p2, data=b"", sw=(0x90, 0x00)) -> LogExchange:
    return LogExchange(APDU(cla, ins, p1, p2, data), Response(b"", sw[0], sw[1]), 0.0)


def test_recorded_card_exact_match_takes_priority():
    exact = _exchange(0x00, 0xB2, 0x01, 0x0C, sw=(0x90, 0x00))
    other = _exchange(0x00, 0xB2, 0x02, 0x0C, sw=(0x6A, 0x83))
    card = RecordedCard([other, exact])

    resp = card(APDU(0x00, 0xB2, 0x01, 0x0C))
    assert (resp.sw1, resp.sw2) == (0x90, 0x00)
    assert card.matches == ["exact"]


def test_recorded_card_falls_back_to_cla_ins_p1_p2_then_ins():
    same_params_different_data = _exchange(0x00, 0xA4, 0x04, 0x00, data=b"\x01\x02")
    same_ins_different_params = _exchange(0x00, 0xA4, 0x00, 0x00)
    card = RecordedCard([same_ins_different_params, same_params_different_data])

    # Mismo CLA/INS/P1/P2 pero datos distintos: no hay "exact", cae a la capa 2.
    resp1 = card(APDU(0x00, 0xA4, 0x04, 0x00, b"\xff\xff"))
    assert card.matches[-1] == "cla-ins-p1-p2"
    assert resp1 is same_params_different_data.response

    # Ya no queda ninguna entrada con P1=04; el único SELECT que sobra tiene
    # otros P1/P2, así que cae a la capa 3 (solo INS).
    resp2 = card(APDU(0x00, 0xA4, 0x04, 0x00))
    assert card.matches[-1] == "ins"
    assert resp2 is same_ins_different_params.response


def test_recorded_card_strict_raises_when_nothing_matches():
    card = RecordedCard([_exchange(0x00, 0xB2, 0x01, 0x0C)], strict=True)
    card(APDU(0x00, 0xB2, 0x01, 0x0C))  # consume la única entrada
    try:
        card(APDU(0x00, 0xCA, 0x9F, 0x36))  # INS distinto: nada que servir
    except RecordedCardError:
        pass
    else:
        raise AssertionError("strict=True debería haber lanzado RecordedCardError")


def test_recorded_card_non_strict_falls_back_to_6d00():
    card = RecordedCard([], strict=False)
    resp = card(APDU(0x00, 0xCA, 0x9F, 0x36))
    assert (resp.sw1, resp.sw2) == (0x6D, 0x00)
    assert card.fallbacks == 1
    assert card.matches == ["fallback"]


def test_recorded_card_serves_repeats_in_order():
    """Dos respuestas grabadas para el mismo (cla,ins,p1,p2): la segunda
    llamada no debe repetir la primera respuesta, sino avanzar a la
    siguiente — igual que la tarjeta real que generó la captura."""
    first = _exchange(0x00, 0xB2, 0x01, 0x0C, sw=(0x90, 0x00))
    second = _exchange(0x00, 0xB2, 0x01, 0x0C, sw=(0x6A, 0x83))
    card = RecordedCard([first, second])

    cmd = APDU(0x00, 0xB2, 0x01, 0x0C)
    r1 = card(cmd)
    r2 = card(cmd)
    assert (r1.sw1, r1.sw2) == (0x90, 0x00)
    assert (r2.sw1, r2.sw2) == (0x6A, 0x83)


def test_from_capture_file_rejects_a_card_dump(tmp_path):
    path = tmp_path / "not-a-session.json"
    path.write_text('{"atr": "3B", "applications": []}', encoding="utf-8")
    try:
        from_capture_file(path)
    except RecordedCardError:
        pass
    else:
        raise AssertionError("un CardDump (resumen de app) no debería aceptarse como sesión")


def test_from_capture_file_round_trips_a_real_session(tmp_path):
    capture_path, exchanges = _record_fake_session(tmp_path)
    send = from_capture_file(capture_path)
    # Reenvía exactamente los mismos comandos grabados, en el mismo orden:
    # cada uno debería resolverse por coincidencia exacta.
    for ex in exchanges:
        resp = send(ex.command)
        assert resp == ex.response
