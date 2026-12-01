"""Catálogo de tipos de nodo de grafo de relay (puro, sin IO).

Puerto de entrada del "P1" de `docs/salmg/plexus.md`: Plexus (salmg) describe
cada tipo de nodo en un JSON generado desde su editor React
(`plexus/schema/catalogue.json` + `plexus/catalogue.py`). EMVy no tiene ese
editor —no se porta la app React, ver el doc— así que el catálogo se expresa
aquí directamente como **literal Python**: una única fuente de verdad, sin
generación ni fichero aparte, consistente con el resto de `core/` (p.ej.
`core.tags`, `core.aids`).

Cada `NodeType` declara sus **puertos** (`Port`: `role` "requester"/"responder"
sobre un `channel` "apdu"/"iso8583", con `oob` para el puerto fuera de banda de
inyección) y sus **campos de configuración** (`Field`). `relaygraph.validate()`
consulta este catálogo para saber qué puertos tiene cada nodo.

Mapeo nodo → pieza EMVy (tabla del doc), por `node_class`:
    terminal   -> `core.emv` (el "probe": discover/select/GPO/AFL),
                  `readers.vpcd` (relay: sirve la cadena como tarjeta
                  virtual vpcd, el SO/terminal real es quien pregunta)
    transform  -> `core.mutations` (mutation), `session.recorder`/`core.apduprint`
                  (trace), `core.intercept` (intercept), inyecciones de
                  `core.mutations` (inject), pausa manual (breakpoint)
    card       -> `tests.fakecard`/una captura (capture), cualquier `send` de
                  `readers/` (pcsc)
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

# ---------------------------------------------------------------------------
# Modelo del catálogo
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Port:
    """Un puerto de un tipo de nodo: lado de una conversación.

    `role`: "requester" (pregunta) o "responder" (contesta). `channel`: "apdu"
    o "iso8583". `oob` marca el puerto fuera-de-banda (inyección hacia la
    tarjeta sin pasar por la cadena principal): admite como máximo una
    conversación igual que cualquier otro puerto, pero no cuenta como "falta
    cablear" un requester normal (ver `relaygraph._port_problems`).
    """
    id: str
    channel: str                # "apdu" | "iso8583"
    role: str                   # "requester" | "responder"
    label: str = ""
    oob: bool = False

    def __post_init__(self) -> None:
        if not self.label:
            object.__setattr__(self, "label", self.id)


@dataclass(frozen=True)
class Field:
    """Un campo de configuración del nodo (solo para mostrar/editar; `validate()`
    no impone tipos sobre `config`, salvo el campo `kind="device"` que ata el
    nodo a un dispositivo — ver `_device_problems`)."""
    key: str
    kind: str                   # "text" | "number" | "bool" | "select" | "hex" | "device" | "yaml"
    label: str = ""
    default: Any = None
    help: str | None = None
    device_kind: str | None = None
    options: tuple[dict[str, str], ...] = ()

    def __post_init__(self) -> None:
        if not self.label:
            object.__setattr__(self, "label", self.key)


@dataclass(frozen=True)
class NodeType:
    """Un tipo de nodo del catálogo: sus puertos, sus campos y a qué pieza de
    EMVy corresponde (`emvy_piece`, informativo — no se usa en validación)."""
    key: str
    title: str
    node_class: str              # "terminal" | "transform" | "card"
    summary: str
    ports: tuple[Port, ...] = ()
    fields: tuple[Field, ...] = ()
    latency_ms: int = 0
    device: str | None = None
    emvy_piece: str = ""
    caveats: tuple[str, ...] = ()
    #: Marca los tipos "terminal" que hablan por contactless, para el aviso de
    #: presupuesto de tiempo (`relaygraph._timing_problems`). Ningún tipo de
    #: este catálogo lo activa todavía (EMVy no tiene aún un nodo terminal
    #: contactless propio — ver docs/salmg/plexus.md, Fase 2/relay vpcd); el
    #: campo queda listo para cuando se añada (p.ej. un terminal sobre BomberCat).
    contactless: bool = False


# ---------------------------------------------------------------------------
# Catálogo
# ---------------------------------------------------------------------------

_PORT_CARD = Port("card", "apdu", "requester", "tarjeta")
_PORT_TERMINAL_RESP = Port("terminal", "apdu", "responder", "terminal")
_PORT_OOB = Port("oob", "apdu", "requester", "fuera de banda", oob=True)

CATALOGUE: dict[str, NodeType] = {
    # -- terminal: el que pregunta (cabeza de la cadena) ---------------------
    "probe": NodeType(
        key="probe",
        title="Sonda de perfilado",
        node_class="terminal",
        summary="Corre el flujo EMV (PPSE/PSE→SELECT→GPO→AFL→registros) y "
                "registra lo que contesta la tarjeta.",
        ports=(_PORT_CARD,),
        fields=(
            Field("depth", "select", "Profundidad", default="standard", options=(
                {"value": "quick", "label": "Rápida — AID y ATR"},
                {"value": "standard", "label": "Estándar — + registros y DOL"},
                {"value": "deep", "label": "Profunda — + barrido de SFI"},
            )),
        ),
        latency_ms=0,
        emvy_piece="core.emv (discover/select/gpo/afl)",
    ),
    "relay": NodeType(
        key="relay",
        title="Relay vpcd",
        node_class="terminal",
        summary="Sirve la cadena como tarjeta virtual al SO vía el driver "
                "vpcd (vsmartcard): un terminal/POS real ve una tarjeta de "
                "verdad y EMVy reenvía cada APDU, a través de los "
                "transforms, hasta la tarjeta física.",
        ports=(_PORT_CARD,),
        fields=(
            Field("host", "text", "Host de vpcd", default="localhost"),
            Field("port", "number", "Puerto de vpcd", default=35963),
            Field("atr", "hex", "ATR a anunciar", default="",
                  help="Vacío usa un ATR de relleno genérico; para una "
                       "relación fiel pon aquí el ATR real de la tarjeta."),
        ),
        latency_ms=0,
        emvy_piece="readers.vpcd",
        caveats=(
            "Necesita el módulo de kernel `vpcd` y `virtualsmartcard` "
            "(vsmartcard) instalados y corriendo — no son una dependencia "
            "de EMVy; ver docs/HARDWARE.md para la instalación.",
        ),
    ),
    "pcsc": NodeType(
        key="pcsc",
        title="Lector PC/SC",
        node_class="card",
        summary="Una tarjeta real en un lector PC/SC conectado a esta máquina "
                "(contacto o contactless).",
        ports=(_PORT_TERMINAL_RESP,),
        fields=(
            Field("device", "device", "Lector", device_kind="pcsc"),
        ),
        latency_ms=12,
        device="pcsc",
        emvy_piece="readers.pcsc (cualquier send: Transceiver)",
    ),
    # -- transform: entre el que pregunta y el que contesta ------------------
    "mutation": NodeType(
        key="mutation",
        title="Mutación",
        node_class="transform",
        summary="Reescribe PDOL/AFL/DOL y tags de respuesta al vuelo según un "
                "playbook (mismo DSL que core.mutations).",
        ports=(_PORT_TERMINAL_RESP, _PORT_CARD),
        fields=(
            Field("playbook", "yaml", "Playbook", default=""),
            Field("log_mutations", "bool", "Registrar cada reescritura", default=True),
        ),
        latency_ms=1,
        emvy_piece="core.mutations (mutating(), apply_command/apply_response)",
    ),
    "trace": NodeType(
        key="trace",
        title="Traza",
        node_class="transform",
        summary="Decodifica TLV y registra el intercambio sin modificarlo.",
        ports=(_PORT_TERMINAL_RESP, _PORT_CARD),
        fields=(
            Field("detail", "select", "Detalle", default="tlv", options=(
                {"value": "raw", "label": "Bytes crudos"},
                {"value": "tlv", "label": "TLV decodificado"},
                {"value": "annotated", "label": "TLV decodificado y anotado"},
            )),
            Field("path", "text", "Guardar en", default=""),
        ),
        latency_ms=0,
        emvy_piece="session.recorder + core.sessionlog + core.apduprint",
    ),
    "intercept": NodeType(
        key="intercept",
        title="Intercept",
        node_class="transform",
        summary="Reescribe tag/valor o fuerza el status word según reglas "
                "MITM (mismo DSL que core.intercept).",
        ports=(_PORT_TERMINAL_RESP, _PORT_CARD),
        fields=(
            Field("rules", "text", "Reglas", default=""),
        ),
        latency_ms=1,
        emvy_piece="core.intercept (intercepting(), parse_rules)",
    ),
    "inject": NodeType(
        key="inject",
        title="Inyección",
        node_class="transform",
        summary="Dispara comandos extra hacia la tarjeta alrededor de un INS "
                "disparador, por el puerto fuera-de-banda.",
        ports=(_PORT_TERMINAL_RESP, _PORT_CARD, _PORT_OOB),
        fields=(
            Field("trigger_ins", "hex", "INS disparador", default="AE"),
            Field("when", "select", "Cuándo", default="after_response", options=(
                {"value": "before_command", "label": "Antes del comando"},
                {"value": "after_response", "label": "Después de la respuesta"},
            )),
            Field("apdu", "hex", "APDU a inyectar", default=""),
            Field("repeat", "bool", "Disparar siempre", default=False),
        ),
        latency_ms=1,
        emvy_piece="core.mutations (inyecciones; injected_commands del playbook)",
    ),
    "breakpoint": NodeType(
        key="breakpoint",
        title="Punto de ruptura",
        node_class="transform",
        summary="Retiene cada APDU que coincida hasta liberarlo manualmente "
                "desde la consola.",
        ports=(_PORT_TERMINAL_RESP, _PORT_CARD),
        fields=(
            Field("match_ins", "hex", "Romper en INS", default=""),
            Field("editable", "bool", "Permitir editar los bytes retenidos", default=True),
        ),
        latency_ms=0,
        emvy_piece="(pendiente: pausa manual sobre un send envuelto)",
        caveats=("Detiene el reloj por completo: cualquier terminal real "
                  "expirará mientras se piensa.",),
    ),
    # -- card: el que contesta (cola de la cadena) ---------------------------
    "capture": NodeType(
        key="capture",
        title="Captura grabada",
        node_class="card",
        summary="Reproduce una sesión guardada. Sin hardware, sin tarjeta, "
                "repetible.",
        ports=(_PORT_TERMINAL_RESP,),
        fields=(
            Field("path", "text", "Fichero de captura", default=""),
            Field("strict", "bool", "Reproducción estricta", default=True,
                  help="Falla ante un comando que la captura no contiene, en "
                       "vez de improvisar una respuesta."),
        ),
        latency_ms=0,
        device="file",
        emvy_piece="tests.fakecard / session.recorder.replay_session",
    ),
}


def get(key: str) -> NodeType | None:
    """El tipo de nodo, o `None` si el catálogo no lo conoce."""
    return CATALOGUE.get(key)


def require(key: str) -> NodeType:
    """El tipo de nodo; lanza `KeyError` si no existe."""
    found = CATALOGUE.get(key)
    if found is None:
        raise KeyError(f"Tipo de nodo desconocido: {key!r}")
    return found


def port_of(key: str, port_id: str) -> Port | None:
    """El puerto `port_id` del tipo de nodo `key`, o `None` si no existe (el
    tipo o el puerto)."""
    spec = CATALOGUE.get(key)
    if spec is None:
        return None
    return next((p for p in spec.ports if p.id == port_id), None)
