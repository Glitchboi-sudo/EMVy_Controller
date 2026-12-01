"""Modelo de grafo de cadenas de relay — PURO, sin hardware.

Puerto "P1" del plan de `docs/salmg/plexus.md`: adapta el modelo de grafos de
**Plexus** (salmg) — `terminal → [transforms…] → tarjeta` — al núcleo puro de
EMVy, con las piezas reales de EMVy detrás de cada tipo de nodo (ver
`core.relaynodes`). No se porta el editor React ni el servidor FastAPI de
Plexus: solo el modelo de datos y sus reglas de validación.

Una arista es una **conversación**, no un empuje unidireccional: un comando
viaja del puerto `requester` al puerto `responder` y la respuesta regresa por
la misma arista. Un puerto tiene un **rol** (`requester` = yo pregunto /
`responder` = yo contesto) sobre un **canal** (`apdu` o `iso8583`). Una arista
es legal cuando ambos puertos comparten canal y tienen roles opuestos.

Nada aquí toca hardware; `validate()` es calculable sobre cualquier `Graph`
construido a mano, sin tarjeta ni lector. La (de)serialización YAML es
**perezosa**: EMVy no depende de PyYAML hoy, así que `yaml` se importa dentro
de `from_yaml`/`to_yaml`/`load`/`save`, y el resto del módulo (dataclasses +
`validate`/`chain`/`from_dict`/`to_dict`) funciona con cero dependencias de
terceros.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Iterator, Literal

from . import relaynodes
from .relaynodes import NodeType, Port

ProblemLevel = Literal["error", "warning"]

#: Presupuesto de tiempo orientativo (no una cifra de especificación): los
#: kernels contactless imponen un límite por intercambio que varía según el
#: kernel. Este aviso existe para que un grafo evidentemente demasiado lento
#: lo diga antes de enchufar hardware. Se compara contra el **viaje de ida y
#: vuelta** (comando + respuesta), que es el intervalo que un terminal
#: realmente cronometra — igual que en `plexus/graph.py`.
TAP_BUDGET_WARN_MS = 60

_REF = re.compile(r"^(?P<node>.+):(?P<port>[^:]+)$")


class GraphError(ValueError):
    """Un grafo (YAML o dict) que no se puede leer. Mensaje de cara al usuario."""


# ---------------------------------------------------------------------------
# Modelo
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PortRef:
    """Referencia `nodo:puerto`, el extremo de una arista."""
    node: str
    port: str

    @classmethod
    def parse(cls, text: str, where: str) -> "PortRef":
        match = _REF.match(text or "")
        if not match:
            raise GraphError(f'{where} debería ser "nodo:puerto", se recibió {text!r}.')
        return cls(match.group("node"), match.group("port"))

    def __str__(self) -> str:
        return f"{self.node}:{self.port}"


@dataclass(frozen=True)
class Node:
    """Un nodo del grafo. `config` queda sin tipar (dict libre) — cada tipo de
    nodo del catálogo (`core.relaynodes`) interpreta sus propios campos."""
    id: str
    type: str
    config: dict[str, Any] = field(default_factory=dict)
    label: str | None = None
    host: str | None = None
    disabled: bool = False
    position: tuple[int, int] = (0, 0)

    @property
    def spec(self) -> NodeType:
        """El tipo de nodo del catálogo. Lanza `KeyError` si `type` no existe
        — lo capturan las reglas de validación (`_port_problems`)."""
        return relaynodes.require(self.type)

    @property
    def name(self) -> str:
        """Cómo llamar a este nodo en un mensaje legible. A diferencia de
        Plexus (que deja que `KeyError` de `spec` se propague), aquí cae a
        `type` si el catálogo no conoce el tipo — para que un nodo con tipo
        inválido siga siendo nombrable en mensajes de error que no pasan por
        `_port_problems`."""
        label = (self.label or "").strip()
        if label:
            return label
        spec = relaynodes.get(self.type)
        return spec.title if spec is not None else self.type


@dataclass(frozen=True)
class Edge:
    """Una arista: une el puerto `source` con el puerto `target`."""
    id: str
    source: PortRef
    target: PortRef


@dataclass(frozen=True)
class Host:
    """Una máquina nombrada a la que se puede asignar un nodo (`Node.host`)."""
    id: str
    name: str
    address: str | None = None
    note: str | None = None


@dataclass(frozen=True)
class Problem:
    """Un motivo por el que el grafo no debería ejecutarse (o un aviso)."""
    code: str
    level: ProblemLevel
    message: str
    node_id: str | None = None
    edge_id: str | None = None

    @property
    def blocking(self) -> bool:
        return self.level == "error"


@dataclass(frozen=True)
class Device:
    """Un dispositivo detectado (p.ej. por `readers.registry`), para que
    `validate()` compruebe si el que un nodo reclama está presente."""
    id: str
    kind: str
    name: str
    host: str = ""
    available: bool = True
    detail: str | None = None


@dataclass(frozen=True)
class Graph:
    """Un grafo de cadena de relay: nodos + aristas + máquinas nombradas."""
    name: str = "untitled"
    hosts: tuple[Host, ...] = ()
    nodes: tuple[Node, ...] = ()
    edges: tuple[Edge, ...] = ()
    version: int = 1

    # -- Búsqueda -------------------------------------------------------
    def node(self, node_id: str) -> Node | None:
        return next((n for n in self.nodes if n.id == node_id), None)

    @property
    def active(self) -> list[Node]:
        return [n for n in self.nodes if not n.disabled]

    def touching(self, ref: PortRef) -> Iterator[Edge]:
        for edge in self.edges:
            if edge.source == ref or edge.target == ref:
                yield edge

    # -- dict <-> Graph (puro) -------------------------------------------
    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "Graph":
        if not isinstance(raw, dict):
            raise GraphError("El grafo debe ser un mapeo.")
        if raw.get("version", 1) != 1:
            raise GraphError(
                f"Versión de grafo no soportada: {raw.get('version')!r}. "
                "Esta build lee la versión 1."
            )

        raw_nodes = raw.get("nodes")
        if not isinstance(raw_nodes, list):
            raise GraphError("`nodes` debe ser una lista.")
        nodes = [_node_from(entry, i) for i, entry in enumerate(raw_nodes)]

        seen: set[str] = set()
        for node in nodes:
            if node.id in seen:
                raise GraphError(f'Dos nodos comparten el id "{node.id}".')
            seen.add(node.id)

        raw_edges = raw.get("edges")
        if raw_edges is None:
            raw_edges = []
        if not isinstance(raw_edges, list):
            raise GraphError("`edges` debe ser una lista.")
        edges = [_edge_from(entry, i, seen) for i, entry in enumerate(raw_edges)]

        raw_hosts = raw.get("hosts")
        host_entries = [
            h for h in (raw_hosts if isinstance(raw_hosts, list) else [])
            if isinstance(h, dict)
        ]

        return cls(
            name=_opt_str(raw.get("name")) or "untitled",
            hosts=tuple(_host_from(h, i) for i, h in enumerate(host_entries)),
            nodes=tuple(nodes),
            edges=tuple(edges),
        )

    def to_dict(self) -> dict[str, Any]:
        document: dict[str, Any] = {"version": 1, "name": self.name}
        if self.hosts:
            document["hosts"] = [_host_to(h) for h in self.hosts]
        document["nodes"] = [_node_to(n) for n in self.nodes]
        document["edges"] = [
            {"id": e.id, "from": str(e.source), "to": str(e.target)} for e in self.edges
        ]
        return document

    # -- YAML (perezoso: sin PyYAML el core de este módulo sigue sirviendo) -
    @classmethod
    def from_yaml(cls, text: str) -> "Graph":
        yaml = _require_yaml()
        try:
            raw = yaml.safe_load(text)
        except yaml.YAMLError as exc:
            raise GraphError(f"YAML inválido: {exc}") from exc
        if not isinstance(raw, dict):
            raise GraphError("El fichero está vacío o no es un mapeo.")
        return cls.from_dict(raw)

    def to_yaml(self) -> str:
        yaml = _require_yaml()
        return yaml.safe_dump(
            self.to_dict(), sort_keys=False, width=88, allow_unicode=True
        )

    @classmethod
    def load(cls, path: str | Path) -> "Graph":
        return cls.from_yaml(Path(path).read_text(encoding="utf-8"))

    def save(self, path: str | Path) -> None:
        Path(path).write_text(self.to_yaml(), encoding="utf-8")


def _require_yaml():
    try:
        import yaml  # type: ignore
    except ImportError as exc:
        raise GraphError(
            "Leer/escribir grafos en YAML requiere PyYAML, que no es una "
            "dependencia de EMVy (`pip install pyyaml`). El modelo de grafo "
            "y `validate()`/`chain()`/`from_dict()`/`to_dict()` no lo necesitan."
        ) from exc
    return yaml


# ---------------------------------------------------------------------------
# Validación
# ---------------------------------------------------------------------------


def validate(graph: Graph, devices: Iterable[Device] = ()) -> list[Problem]:
    """Todos los motivos por los que este grafo no debería arrancar, peor primero."""
    by_id = {d.id: d for d in devices}
    problems: list[Problem] = []

    if not graph.active:
        return [Problem("empty", "warning", "El grafo está vacío.")]

    problems += _edge_problems(graph)
    problems += _chain_problems(graph)
    problems += _port_problems(graph)
    problems += _device_problems(graph, by_id)
    problems += _host_problems(graph)
    problems += _timing_problems(graph)

    # ¿Hay cadena siquiera? Al final, y solo si nada de lo anterior ya lo
    # explica — "la sonda no tiene nada en su puerto tarjeta" dice más que
    # "no hay cadena completa", y decir ambas cosas lo dice dos veces.
    if not any(p.blocking for p in problems) and len(chain(graph)) < 2:
        problems.append(
            Problem(
                "no-chain",
                "error",
                "No hay una cadena completa: un grafo necesita algo que "
                "pregunte y algo que conteste.",
            )
        )

    problems.sort(key=lambda p: 0 if p.level == "error" else 1)
    return problems


def _edge_problems(graph: Graph) -> list[Problem]:
    """¿Es cada arista una que un editor habría dejado trazar?

    Sin un editor que lo impida al arrastrar el cable, un grafo escrito a mano
    (YAML, generado, o construido por otro) puede nombrar un ciclo, una
    auto-arista, dos requesters unidos entre sí o un puerto llevando dos
    conversaciones a la vez; estas reglas lo detectan antes de tocar hardware.
    """
    out: list[Problem] = []
    active = {n.id for n in graph.active}
    claimed: dict[PortRef, str] = {}

    for edge in graph.edges:
        if edge.source.node not in active or edge.target.node not in active:
            # Una arista hacia un nodo deshabilitado no es un error —
            # deshabilitar es cómo se aparca parte de un montaje—; un nodo
            # inexistente ya se rechaza al parsear (`from_dict`).
            continue

        if edge.source.node == edge.target.node:
            out.append(
                Problem(
                    "self-edge",
                    "error",
                    "%s está cableado a sí mismo. Un nodo no puede hablar "
                    "consigo mismo." % graph.node(edge.source.node).name,
                    node_id=edge.source.node,
                    edge_id=edge.id,
                )
            )
            continue

        source = _port_of(graph, edge.source)
        target = _port_of(graph, edge.target)

        if source is None or target is None:
            missing = edge.source if source is None else edge.target
            out.append(
                Problem(
                    "unknown-port",
                    "error",
                    'No existe el puerto "%s" en %s.'
                    % (missing.port, graph.node(missing.node).name),
                    node_id=missing.node,
                    edge_id=edge.id,
                )
            )
            continue

        if source.channel != target.channel:
            out.append(
                Problem(
                    "wrong-channel",
                    "error",
                    "Un puerto %s no lleva %s." % (source.channel, target.channel),
                    node_id=edge.source.node,
                    edge_id=edge.id,
                )
            )
            continue

        if source.role == target.role:
            both = "preguntan" if source.role == "requester" else "contestan"
            out.append(
                Problem(
                    "same-role",
                    "error",
                    "Ambos puertos %s. Una arista une uno que pregunta con "
                    "uno que contesta." % both,
                    node_id=edge.source.node,
                    edge_id=edge.id,
                )
            )
            continue

        # Una conversación por puerto, salvo el puerto `oob` del extremo
        # origen: una arista fuera-de-banda aterriza, por definición, en el
        # puerto terminal de una tarjeta que ya está en una cadena — así que
        # solo el origen cuenta (un cable `oob` por nodo), no el destino.
        ends = [(edge.source, source)]
        if not source.oob:
            ends.append((edge.target, target))

        for ref, port in ends:
            held = claimed.get(ref)
            if held is not None and held != edge.id:
                out.append(
                    Problem(
                        "port-contended",
                        "error",
                        "El puerto %s de %s está cableado dos veces."
                        % (port.label, graph.node(ref.node).name),
                        node_id=ref.node,
                        edge_id=edge.id,
                    )
                )
            else:
                claimed[ref] = edge.id

    cycle = _find_cycle(graph)
    if cycle:
        out.append(
            Problem(
                "cycle",
                "error",
                "Estos nodos forman un bucle: %s. Una conversación tiene "
                "que terminar en algún punto." % " -> ".join(cycle),
                node_id=cycle[0],
            )
        )

    return out


def _port_of(graph: Graph, ref: PortRef) -> Port | None:
    node = graph.node(ref.node)
    if node is None:
        return None
    return relaynodes.port_of(node.type, ref.port)


def _find_cycle(graph: Graph) -> list[str]:
    """El primer ciclo alcanzable siguiendo aristas, como lista de ids de nodo.

    Las aristas fuera-de-banda también se siguen: un nodo de inyección
    cableado de vuelta hacia su propio origen sigue siendo un bucle.
    """
    following: dict[str, list[str]] = {}
    for edge in graph.edges:
        following.setdefault(edge.source.node, []).append(edge.target.node)

    WHITE, GREY, BLACK = 0, 1, 2
    colour: dict[str, int] = {}

    def walk(node_id: str, path: list[str]) -> list[str]:
        colour[node_id] = GREY
        path.append(node_id)
        for nxt in following.get(node_id, ()):
            shade = colour.get(nxt, WHITE)
            if shade == GREY:
                return path[path.index(nxt):] + [nxt]
            if shade == WHITE:
                found = walk(nxt, path)
                if found:
                    return found
        path.pop()
        colour[node_id] = BLACK
        return []

    for node in graph.active:
        if colour.get(node.id, WHITE) == WHITE:
            found = walk(node.id, [])
            if found:
                return found
    return []


def _port_problems(graph: Graph) -> list[Problem]:
    out: list[Problem] = []
    for node in graph.active:
        spec = relaynodes.get(node.type)
        if spec is None:
            out.append(
                Problem(
                    "unknown-type",
                    "error",
                    f'Tipo de nodo desconocido "{node.type}". Este grafo se '
                    "guardó con otra versión del catálogo.",
                    node_id=node.id,
                )
            )
            continue

        for port in spec.ports:
            if any(graph.touching(PortRef(node.id, port.id))):
                continue
            # Un requester sin nada que preguntar no puede correr. Un
            # responder sin nadie que le pregunte simplemente está sin usar,
            # lo cual es normal a medio construir.
            if port.role == "requester" and not port.oob:
                out.append(
                    Problem(
                        "unwired-requester",
                        "error",
                        f"{node.name} no tiene nada en su puerto {port.label}.",
                        node_id=node.id,
                    )
                )
            elif port.role == "requester":
                out.append(
                    Problem(
                        "unwired-oob",
                        "warning",
                        f"{node.name} no tiene nada en su puerto {port.label}, "
                        "así que dejará pasar el tráfico sin inyectar nada.",
                        node_id=node.id,
                    )
                )
            elif port.role == "responder":
                out.append(
                    Problem(
                        "unwired-responder",
                        "warning",
                        f"Nadie le pregunta nada a {node.name}. Quedará ocioso.",
                        node_id=node.id,
                    )
                )
    return out


def _device_problems(graph: Graph, devices: dict[str, Device]) -> list[Problem]:
    out: list[Problem] = []
    claims: dict[str, list[Node]] = {}

    for node in graph.active:
        spec = relaynodes.get(node.type)
        if spec is None or spec.device is None:
            continue
        field_key = next((f.key for f in spec.fields if f.kind == "device"), None)
        if field_key is None:
            continue
        bound = node.config.get(field_key)
        if not isinstance(bound, str) or not bound:
            out.append(
                Problem(
                    "unbound-device",
                    "error",
                    f"{node.name} no tiene dispositivo seleccionado.",
                    node_id=node.id,
                )
            )
            continue
        claims.setdefault(bound, []).append(node)

    for device_id, holders in claims.items():
        device = devices.get(device_id)
        label = device.name if device else device_id

        if device is not None and not device.available:
            out.append(
                Problem(
                    "device-missing",
                    "error",
                    f"{label} no está presente. Conéctalo, o elige otro.",
                    node_id=holders[0].id,
                )
            )

        if len(holders) > 1:
            names = " y ".join(n.name for n in holders)
            out.append(
                Problem(
                    "device-contended",
                    "error",
                    f"{names} reclaman {label} a la vez. Un dispositivo no "
                    "puede ser destino e iniciador al mismo tiempo — el "
                    "fallo que sale de intentarlo es un timeout, no un "
                    "mensaje.",
                    node_id=holders[1].id,
                )
            )
    return out


def _host_problems(graph: Graph) -> list[Problem]:
    out: list[Problem] = []
    host_of = {n.id: (n.host or "") for n in graph.active}

    for edge in graph.edges:
        source_host = host_of.get(edge.source.node)
        target_host = host_of.get(edge.target.node)
        if source_host is None or target_host is None or source_host == target_host:
            continue

        target = graph.node(edge.target.node)
        if target is None or relaynodes.get(target.type) is None:
            continue

        protected = any(
            isinstance(target.config.get(key), str) and target.config[key].strip()
            for key in ("pairing", "cafile")
        )
        if not protected:
            out.append(
                Problem(
                    "unpaired-link",
                    "warning",
                    "Esta arista cruza máquinas y lleva tráfico de tarjeta "
                    f"sin autenticar. Pon un secreto de pairing en "
                    f"{target.name}, o túnelízalo por SSH.",
                    node_id=target.id,
                    edge_id=edge.id,
                )
            )
    return out


def chain_latency(graph: Graph, start_id: str) -> int:
    """Milisegundos esperados por intercambio a lo largo de la cadena que
    arranca en `start_id`. Solo nodos activos: uno deshabilitado no está en
    la conversación."""
    total = 0
    seen: set[str] = set()
    alive = {n.id: n for n in graph.active}
    current: str | None = start_id

    while current and current not in seen:
        seen.add(current)
        node = alive.get(current)
        if node is None:
            break
        spec = relaynodes.get(node.type)
        total += spec.latency_ms if spec else 0
        step = next(
            (e for e in graph.edges if e.source.node == current and e.source.port != "oob"),
            None,
        )
        current = step.target.node if step else None

    return total


def _timing_problems(graph: Graph) -> list[Problem]:
    out: list[Problem] = []
    for node in graph.active:
        spec = relaynodes.get(node.type)
        if spec is None or not spec.contactless:
            continue
        # Ida y vuelta: el intervalo que el terminal realmente cronometra.
        ms = chain_latency(graph, node.id) * 2
        if ms >= TAP_BUDGET_WARN_MS:
            out.append(
                Problem(
                    "tap-budget",
                    "warning",
                    f"Unos {ms} ms por intercambio, ida y vuelta. Cerca de "
                    "lo que un kernel contactless tolerará — esperables "
                    "taps perdidos.",
                    node_id=node.id,
                )
            )
    return out


def _roots(graph: Graph) -> list[Node]:
    """Nodos que solo preguntan (tienen un puerto requester no-oob y ningún
    puerto responder): la cabeza de una cadena."""
    return [
        n for n in graph.active
        if (spec := relaynodes.get(n.type)) is not None
        and any(p.role == "requester" and not p.oob for p in spec.ports)
        and not any(p.role == "responder" for p in spec.ports)
    ]


def _chain_problems(graph: Graph) -> list[Problem]:
    """Un grafo, una conversación.

    `chain()` arranca en un nodo que solo pregunta y sigue las aristas. Si hay
    más de uno así, hay más de una cadena — y correr "la primera que
    encuentre" sin decir nada del resto sería ejecutar silenciosamente solo
    parte del grafo.
    """
    roots = _roots(graph)
    if len(roots) < 2:
        return []

    def where(node: Node) -> str:
        return f"{node.name} ({node.id})"

    return [
        Problem(
            "two-chains",
            "error",
            "Este grafo tiene %d cadenas separadas: %s. Solo se corre una a "
            "la vez, y sería la que arranca en %s."
            % (len(roots), ", ".join(where(n) for n in roots), where(roots[0])),
            node_id=roots[1].id,
        )
    ]


def chain(graph: Graph) -> list[Node]:
    """Los nodos que atraviesa un comando, en orden.

    Arranca en un nodo que solo pregunta, sigue la arista que sale de cada
    uno, y para cuando ya nada pregunta más. Las aristas fuera-de-banda se
    saltan: son un canal lateral hacia la tarjeta, no un paso de la
    conversación principal. Un nodo deshabilitado termina el recorrido ahí.
    """
    roots = _roots(graph)
    if not roots:
        return []

    out: list[Node] = []
    seen: set[str] = set()
    alive = {n.id: n for n in graph.active}
    current: Node | None = roots[0]

    while current is not None and current.id not in seen:
        seen.add(current.id)
        out.append(current)
        step = next(
            (e for e in graph.edges if e.source.node == current.id and e.source.port != "oob"),
            None,
        )
        current = alive.get(step.target.node) if step else None

    return out


# ---------------------------------------------------------------------------
# Parsing (dict <-> dataclasses)
# ---------------------------------------------------------------------------


def _opt_str(value: Any) -> str | None:
    return value if isinstance(value, str) else None


def _position(at: Any) -> tuple[int, int]:
    if (
        isinstance(at, (list, tuple))
        and len(at) == 2
        and all(isinstance(v, (int, float)) and not isinstance(v, bool) for v in at)
    ):
        return (int(at[0]), int(at[1]))
    return (0, 0)


def _require_str(value: Any, where: str) -> str:
    if not isinstance(value, str) or not value:
        raise GraphError(f"{where} debe ser una cadena no vacía.")
    return value


def _node_from(entry: Any, index: int) -> Node:
    if not isinstance(entry, dict):
        raise GraphError(f"El nodo {index} no es un mapeo.")

    node_id = _require_str(entry.get("id"), f"nodes[{index}].id")
    type_key = _require_str(entry.get("type"), f"nodes[{index}].type")
    if relaynodes.get(type_key) is None:
        raise GraphError(
            f'El nodo "{node_id}" tiene tipo "{type_key}", que esta build no conoce.'
        )

    config = entry.get("config")

    return Node(
        id=node_id,
        type=type_key,
        position=_position(entry.get("at")),
        config=config if isinstance(config, dict) else {},
        label=_opt_str(entry.get("label")),
        host=_opt_str(entry.get("host")),
        disabled=entry.get("disabled") is True,
    )


def _edge_from(entry: Any, index: int, known: set[str]) -> Edge:
    if not isinstance(entry, dict):
        raise GraphError(f"La arista {index} no es un mapeo.")

    source = PortRef.parse(
        _require_str(entry.get("from"), f"edges[{index}].from"), f"edges[{index}].from"
    )
    target = PortRef.parse(
        _require_str(entry.get("to"), f"edges[{index}].to"), f"edges[{index}].to"
    )

    for ref, where in ((source, "from"), (target, "to")):
        if ref.node not in known:
            raise GraphError(
                f'edges[{index}].{where} nombra el nodo "{ref.node}", que no existe.'
            )

    return Edge(
        id=_opt_str(entry.get("id")) or f"{source}->{target}",
        source=source,
        target=target,
    )


def _host_from(entry: Any, index: int) -> Host:
    if not isinstance(entry, dict):
        raise GraphError(f"El host {index} no es un mapeo.")
    host_id = _require_str(entry.get("id"), f"hosts[{index}].id")
    name = entry.get("name")
    return Host(
        id=host_id,
        name=name if isinstance(name, str) else host_id,
        address=_opt_str(entry.get("address")),
        note=_opt_str(entry.get("note")),
    )


def _node_to(node: Node) -> dict[str, Any]:
    out: dict[str, Any] = {"id": node.id, "type": node.type}
    if node.label:
        out["label"] = node.label
    if node.host:
        out["host"] = node.host
    if node.disabled:
        out["disabled"] = True
    out["at"] = [int(node.position[0]), int(node.position[1])]
    if node.config:
        out["config"] = node.config
    return out


def _host_to(host: Host) -> dict[str, Any]:
    out: dict[str, Any] = {"id": host.id, "name": host.name}
    if host.address:
        out["address"] = host.address
    if host.note:
        out["note"] = host.note
    return out
