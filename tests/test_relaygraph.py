"""Tests del modelo de grafo de relay (puro) — `core.relaygraph` + `core.relaynodes`.

Cubre: una cadena válida `probe -> mutation -> capture` sin problemas de nivel
error; cada regla de validación disparándose sobre un grafo manipulado a
propósito; `chain()` en orden; round-trip `from_dict`/`to_dict`; y (si PyYAML
está instalado) round-trip YAML.
"""
from __future__ import annotations

import pytest

from emvy.core import relaygraph as rg
from emvy.core import relaynodes


def _node(node_id, type_, **kw):
    return rg.Node(id=node_id, type=type_, **kw)


def _edge(edge_id, source, target):
    return rg.Edge(
        id=edge_id,
        source=rg.PortRef.parse(source, "from"),
        target=rg.PortRef.parse(target, "to"),
    )


def _codes(problems):
    return {p.code for p in problems}


# ---------------------------------------------------------------------------
# Cadena válida
# ---------------------------------------------------------------------------


def _valid_chain_graph() -> rg.Graph:
    return rg.Graph(
        name="probe a capture",
        nodes=(
            _node("probe-1", "probe"),
            _node("mutation-1", "mutation", label="seq"),
            _node("capture-1", "capture", config={"path": "cap.jsonl"}),
        ),
        edges=(
            _edge("e1", "probe-1:card", "mutation-1:terminal"),
            _edge("e2", "mutation-1:card", "capture-1:terminal"),
        ),
    )


def test_valid_chain_has_no_blocking_problems():
    graph = _valid_chain_graph()
    problems = rg.validate(graph)
    assert not any(p.blocking for p in problems)


def test_chain_returns_nodes_in_order():
    graph = _valid_chain_graph()
    ids = [n.id for n in rg.chain(graph)]
    assert ids == ["probe-1", "mutation-1", "capture-1"]


def test_chain_latency_sums_active_nodes():
    graph = _valid_chain_graph()
    total = rg.chain_latency(graph, "probe-1")
    expected = (
        relaynodes.require("probe").latency_ms
        + relaynodes.require("mutation").latency_ms
        + relaynodes.require("capture").latency_ms
    )
    assert total == expected


# ---------------------------------------------------------------------------
# Reglas de aristas
# ---------------------------------------------------------------------------


def test_self_edge():
    graph = rg.Graph(
        nodes=(_node("m1", "mutation"),),
        edges=(_edge("e", "m1:card", "m1:terminal"),),
    )
    assert "self-edge" in _codes(rg.validate(graph))


def test_unknown_port():
    graph = rg.Graph(
        nodes=(_node("p1", "probe"), _node("c1", "capture")),
        edges=(_edge("e", "p1:bogus", "c1:terminal"),),
    )
    assert "unknown-port" in _codes(rg.validate(graph))


def test_wrong_channel(monkeypatch):
    # Nuestro catálogo real solo declara el canal "apdu"; se añade un tipo
    # sintético con canal "iso8583" para ejercitar la regla sin tocar el
    # catálogo real (monkeypatch revierte solo al terminar el test).
    iso_type = relaynodes.NodeType(
        key="iso-stub",
        title="ISO stub",
        node_class="host",
        summary="Tipo de prueba con un puerto iso8583.",
        ports=(relaynodes.Port("out", "iso8583", "requester", "salida"),),
    )
    monkeypatch.setitem(relaynodes.CATALOGUE, "iso-stub", iso_type)

    graph = rg.Graph(
        nodes=(_node("iso-1", "iso-stub"), _node("c1", "capture")),
        edges=(_edge("e", "iso-1:out", "c1:terminal"),),
    )
    assert "wrong-channel" in _codes(rg.validate(graph))


def test_same_role():
    # mutation.terminal y capture.terminal son ambos "responder" (apdu):
    # unirlos entre sí viola "roles opuestos".
    graph = rg.Graph(
        nodes=(_node("m1", "mutation"), _node("c1", "capture")),
        edges=(_edge("e", "m1:terminal", "c1:terminal"),),
    )
    assert "same-role" in _codes(rg.validate(graph))


def test_port_contended():
    graph = rg.Graph(
        nodes=(
            _node("probe-1", "probe"),
            _node("mutation-1", "mutation"),
            _node("mutation-2", "mutation"),
        ),
        edges=(
            _edge("e1", "probe-1:card", "mutation-1:terminal"),
            _edge("e2", "probe-1:card", "mutation-2:terminal"),
        ),
    )
    assert "port-contended" in _codes(rg.validate(graph))


def test_cycle():
    graph = rg.Graph(
        nodes=(
            _node("a", "mutation"),
            _node("b", "mutation"),
            _node("c", "mutation"),
        ),
        edges=(
            _edge("e1", "a:card", "b:terminal"),
            _edge("e2", "b:card", "c:terminal"),
            _edge("e3", "c:card", "a:terminal"),
        ),
    )
    assert "cycle" in _codes(rg.validate(graph))


def test_two_chains():
    graph = rg.Graph(
        nodes=(
            _node("probe-1", "probe"),
            _node("capture-1", "capture"),
            _node("probe-2", "probe"),
            _node("capture-2", "capture"),
        ),
        edges=(
            _edge("e1", "probe-1:card", "capture-1:terminal"),
            _edge("e2", "probe-2:card", "capture-2:terminal"),
        ),
    )
    assert "two-chains" in _codes(rg.validate(graph))


def test_unwired_requester():
    # Un nodo mutation suelto: su puerto "card" (requester, no-oob) sin cablear.
    graph = rg.Graph(nodes=(_node("m1", "mutation"),))
    problems = rg.validate(graph)
    assert "unwired-requester" in _codes(problems)
    assert any(p.node_id == "m1" and p.blocking for p in problems if p.code == "unwired-requester")


def test_unwired_responder_is_a_warning():
    graph = rg.Graph(nodes=(_node("c1", "capture"),))
    problems = rg.validate(graph)
    hit = next(p for p in problems if p.code == "unwired-responder")
    assert hit.level == "warning"


def test_unwired_oob_is_a_warning_on_an_otherwise_valid_chain():
    graph = rg.Graph(
        nodes=(
            _node("probe-1", "probe"),
            _node("inject-1", "inject"),
            _node("capture-1", "capture"),
        ),
        edges=(
            _edge("e1", "probe-1:card", "inject-1:terminal"),
            _edge("e2", "inject-1:card", "capture-1:terminal"),
            # El puerto "oob" de inject-1 se deja sin cablear.
        ),
    )
    problems = rg.validate(graph)
    hit = next(p for p in problems if p.code == "unwired-oob")
    assert hit.level == "warning"
    assert not any(p.blocking for p in problems)


def test_unknown_type():
    graph = rg.Graph(nodes=(_node("weird-1", "bogus-type"),))
    problems = rg.validate(graph)
    assert "unknown-type" in _codes(problems)


# ---------------------------------------------------------------------------
# Dispositivos y máquinas
# ---------------------------------------------------------------------------


def test_unbound_device():
    graph = rg.Graph(
        nodes=(_node("probe-1", "probe"), _node("pcsc-1", "pcsc")),
        edges=(_edge("e1", "probe-1:card", "pcsc-1:terminal"),),
    )
    assert "unbound-device" in _codes(rg.validate(graph))


def test_device_missing():
    graph = rg.Graph(
        nodes=(
            _node("probe-1", "probe"),
            _node("pcsc-1", "pcsc", config={"device": "dev-1"}),
        ),
        edges=(_edge("e1", "probe-1:card", "pcsc-1:terminal"),),
    )
    devices = [rg.Device(id="dev-1", kind="pcsc", name="Alcor AU9540", available=False)]
    assert "device-missing" in _codes(rg.validate(graph, devices))


def test_device_contended():
    graph = rg.Graph(
        nodes=(
            _node("probe-1", "probe"),
            _node("pcsc-1", "pcsc", config={"device": "dev-1"}),
            _node("pcsc-2", "pcsc", config={"device": "dev-1"}),
        ),
    )
    assert "device-contended" in _codes(rg.validate(graph))


def test_unpaired_link_warning_crossing_hosts():
    graph = rg.Graph(
        nodes=(
            _node("probe-1", "probe", host="laptop"),
            _node("capture-1", "capture", host="server"),
        ),
        edges=(_edge("e1", "probe-1:card", "capture-1:terminal"),),
    )
    hit = next(p for p in rg.validate(graph) if p.code == "unpaired-link")
    assert hit.level == "warning"


def test_tap_budget_warning(monkeypatch):
    contactless_probe = relaynodes.NodeType(
        key="probe-cl",
        title="Sonda contactless",
        node_class="terminal",
        summary="Sonda de prueba marcada contactless.",
        ports=(relaynodes.Port("card", "apdu", "requester", "tarjeta"),),
        latency_ms=40,
        contactless=True,
    )
    monkeypatch.setitem(relaynodes.CATALOGUE, "probe-cl", contactless_probe)

    graph = rg.Graph(
        nodes=(_node("probe-1", "probe-cl"), _node("capture-1", "capture")),
        edges=(_edge("e1", "probe-1:card", "capture-1:terminal"),),
    )
    assert "tap-budget" in _codes(rg.validate(graph))


def test_empty_graph_is_just_a_warning():
    graph = rg.Graph()
    problems = rg.validate(graph)
    assert _codes(problems) == {"empty"}
    assert not problems[0].blocking


# ---------------------------------------------------------------------------
# dict <-> Graph
# ---------------------------------------------------------------------------


def test_from_dict_to_dict_roundtrip():
    graph = rg.Graph(
        name="mi grafo",
        hosts=(rg.Host(id="lab", name="Portátil de laboratorio", address="127.0.0.1"),),
        nodes=(
            _node("probe-1", "probe", position=(10, 20), config={"depth": "deep"}),
            _node(
                "capture-1",
                "capture",
                label="captura guardada",
                disabled=True,
                config={"path": "cap.jsonl", "strict": False},
            ),
        ),
        edges=(_edge("e1", "probe-1:card", "capture-1:terminal"),),
    )
    as_dict = graph.to_dict()
    restored = rg.Graph.from_dict(as_dict)
    assert restored.to_dict() == as_dict
    assert restored.name == "mi grafo"
    assert restored.node("capture-1").disabled is True
    assert restored.node("capture-1").config["path"] == "cap.jsonl"
    assert restored.hosts[0].name == "Portátil de laboratorio"


def test_from_dict_rejects_unknown_node_type():
    with pytest.raises(rg.GraphError):
        rg.Graph.from_dict({"version": 1, "nodes": [{"id": "x", "type": "no-existe"}]})


def test_from_dict_rejects_duplicate_ids():
    with pytest.raises(rg.GraphError):
        rg.Graph.from_dict(
            {
                "version": 1,
                "nodes": [
                    {"id": "x", "type": "probe"},
                    {"id": "x", "type": "capture"},
                ],
            }
        )


def test_from_dict_rejects_edge_to_unknown_node():
    with pytest.raises(rg.GraphError):
        rg.Graph.from_dict(
            {
                "version": 1,
                "nodes": [{"id": "x", "type": "probe"}],
                "edges": [{"from": "x:card", "to": "nope:terminal"}],
            }
        )


def test_from_dict_rejects_unsupported_version():
    with pytest.raises(rg.GraphError):
        rg.Graph.from_dict({"version": 2, "nodes": []})


# ---------------------------------------------------------------------------
# YAML (opcional)
# ---------------------------------------------------------------------------


def test_yaml_roundtrip():
    pytest.importorskip("yaml")
    graph = _valid_chain_graph()
    text = graph.to_yaml()
    restored = rg.Graph.from_yaml(text)
    assert restored == graph


def test_yaml_load_save(tmp_path):
    pytest.importorskip("yaml")
    graph = _valid_chain_graph()
    path = tmp_path / "graph.yaml"
    graph.save(path)
    restored = rg.Graph.load(path)
    assert restored == graph


def test_relaynodes_catalogue_has_the_mapped_node_classes():
    assert relaynodes.require("probe").node_class == "terminal"
    assert relaynodes.require("pcsc").node_class == "card"
    assert relaynodes.require("capture").node_class == "card"
    for key in ("mutation", "trace", "intercept", "inject", "breakpoint"):
        assert relaynodes.require(key).node_class == "transform"
    with pytest.raises(KeyError):
        relaynodes.require("no-existe")
    assert relaynodes.get("no-existe") is None
