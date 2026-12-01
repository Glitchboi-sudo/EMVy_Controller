"""Motor `Chain` de la cadena de relay — puerto "P2" de `docs/salmg/plexus.md`.

Compone las piezas que EMVy ya tiene (`core.mutations`, `core.intercept`,
`core.sessionlog`/`core.apduprint`, `core.emv`) detrás de un `relaygraph.Graph`
(P1, ya mergeado) para ejecutarlo **sin hardware**: el rig estrella de Plexus
— `probe → mutation → capture` — corre hoy mismo con las piezas de este
fichero y una captura grabada, cero tarjeta y cero lector.

Espejo directo de `plexus/runtime/ports.py` (`Chain` + los Protocols
`CardNode`/`TransformNode`/`TerminalNode`, el bracketing outward-in/inward-out
de los transforms) y de `plexus/runtime/engine.py` (revalidar antes de armar,
construir en orden de cadena, nunca confiar en quien llama). Adaptado, no
calcado: EMVy no tiene un `CardNode` con `connect/get_atr/disconnect` — la
"tarjeta" es, como en todo el proyecto, cualquier `Transceiver`
(`core.apdu.Transceiver = Callable[[APDU | bytes], Response]`); el hardware lo
abre quien llama (`readers.registry`), nunca este módulo.

Los transforms trabajan a nivel de **bytes crudos** (comando completo /
`data + SW1 + SW2` de la respuesta), igual que `plexus/runtime/ports.py` — así
el bracketing es observable y testeable sin tener que reconstruir un `APDU`
en cada nodo; cada adaptador (`_MutationTransform`, `_InterceptTransform`…)
convierte a `APDU`/`Response` solo mientras llama a la pieza real de EMVy que
envuelve.

No se abre ningún lector aquí: `run_graph()` recibe `card_send` (el `send` de
un lector ya abierto) para los nodos `pcsc`; el nodo `capture` sí hace una
única E/S de disco (leer la captura), igual que `relaygraph.Graph.load/save`
ya hacen para el propio grafo — ver `session.recorded` (import perezoso, para
no acoplar `core` a `session` al cargar el módulo).

Lo que **no** se intenta correr offline (ver cada constructor más abajo, y el
catálogo en `core.relaynodes`):
  * `breakpoint` corre en modo **best-effort**: cuenta coincidencias pero no
    detiene la cadena — un `run_graph()` colgado esperando una consola que no
    existe en modo headless sería peor que no bloquear.
  * las **inyecciones** (`injections`) que puede llevar un playbook de
    `mutation` se rechazan al construir: ese nodo no tiene puerto fuera de
    banda en el catálogo (solo `inject` lo tiene) — usa un nodo `inject`
    aparte.
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable, Protocol, Sequence, runtime_checkable

from . import apduprint, intercept, mutations, relaygraph, sessionlog, tlv
from .apdu import APDU, Response, Transceiver
from .emv import (
    Application,
    discover,
    get_processing_options,
    merge_records,
    read_afl_records,
    select_application,
    sweep_records,
)
from .hexutil import from_hex
from .intercept import to_apdu
from .sessionlog import LogExchange


class RelayError(RuntimeError):
    """El grafo no se puede correr, o un nodo no tiene implementación offline.

    De cara al usuario (mensaje accionable) — mismo papel que `EngineError` /
    `TerminalUnavailable` / `CardUnavailable` / `TransformError` en Plexus,
    colapsados en una sola clase: aquí basta con decir *qué* nodo y *por qué*.
    """


# ---------------------------------------------------------------------------
# Los tres roles de nodo (espejo de los 3 Protocols de plexus/runtime/ports.py)
# ---------------------------------------------------------------------------
@runtime_checkable
class TransformNode(Protocol):
    """Algo que se sienta en la conversación: reescribe o solo observa.

    Ambos métodos reciben y devuelven **bytes crudos**: `on_command` el APDU
    de comando completo (`APDU.to_bytes()`); `on_response` el comando que
    realmente llegó a la tarjeta (ya mutado por los transforms anteriores) y
    los datos de respuesta con el status word al final (`data + SW1 + SW2`,
    la misma convención que usa `core.sessionlog.to_hexlog`). Devolver el
    argumento sin cambios es una implementación perfectamente válida.
    """

    def on_command(self, command: bytes) -> bytes: ...

    def on_response(self, command: bytes, response: bytes) -> bytes: ...


class TerminalNode(Protocol):
    """Algo que pregunta. Posee el bucle; el motor solo lo invoca y se aparta."""

    def drive(self, chain: "Chain", stop: Callable[[], bool]) -> None: ...


# ---------------------------------------------------------------------------
# La cadena
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class ExchangeTrace:
    """Un intercambio tal y como atravesó la cadena.

    `asked` es el comando tal cual lo pidió la terminal, antes de que ningún
    transform lo tocara; `command`/`response` son lo que realmente vio la
    tarjeta y lo que realmente vio la terminal (ya con las mutaciones
    aplicadas) — así la diferencia entre ambos es visible, no inferida, igual
    que el `_Observer` de Plexus separa "lo que contestó la tarjeta" de "lo
    que se reenvía". `mutated_by` son los ids de nodo (en el orden de la
    cadena, cada uno aparece como mucho una vez) que reescribieron algo en
    este intercambio, para que un printer/GUI pueda resaltarlos.
    """

    seq: int
    asked: bytes
    command: APDU
    response: Response
    mutated_by: tuple[str, ...]
    elapsed_ms: float


@dataclass(frozen=True)
class RunResult:
    """Lo que devuelve `run_graph()`: suficiente para imprimir una traza o
    pintarla en la GUI sin tener que volver a tocar la cadena."""

    graph_name: str
    node_order: tuple[str, ...]
    exchanges: tuple[ExchangeTrace, ...]
    warnings: tuple[relaygraph.Problem, ...]
    summary: tuple[str, ...]


def _as_bytes(value) -> bytes:
    """Normaliza lo que devuelva un transform. Un hook puede devolver
    `bytearray` sin pensarlo; un `str` no tiene sentido aquí (a diferencia de
    Plexus, que heredó rutas que trataban con `str` de un relay histórico) y
    se rechaza con un mensaje claro en vez de confundirse con latin-1."""
    if isinstance(value, bytes):
        return value
    if isinstance(value, bytearray):
        return bytes(value)
    raise RelayError(
        f"un nodo devolvió {type(value).__name__}, que no es un APDU en bytes."
    )


def _response_bytes(response: Response) -> bytes:
    return response.data + bytes([response.sw1 & 0xFF, response.sw2 & 0xFF])


def _response_from_bytes(raw: bytes) -> Response:
    if len(raw) < 2:
        raise RelayError(
            "un transform devolvió una respuesta de menos de 2 bytes "
            "(no le queda sitio para el status word)."
        )
    return Response(raw[:-2], raw[-2], raw[-1])


class Chain:
    """La tarjeta, envuelta en sus transforms, como una cosa que una terminal
    puede conducir con un único `transmit(apdu) -> Response`.

    Cada comando atraviesa los transforms **de fuera hacia adentro** (en el
    orden de la cadena, terminal→tarjeta) y cada respuesta **de dentro hacia
    afuera** (tarjeta→terminal) — el único orden en el que los dos métodos de
    un mismo transform abrazan el mismo intercambio. Espejo de
    `plexus.runtime.ports.Chain._transmit`.
    """

    def __init__(
        self,
        card_send: Transceiver,
        transforms: Sequence[tuple[str, TransformNode]],
        *,
        on_event: Callable[[ExchangeTrace], None] | None = None,
    ) -> None:
        self._send = card_send
        self._transforms = list(transforms)
        self._on_event = on_event
        self.exchanges: list[ExchangeTrace] = []
        self._seq = 0

    def transmit(self, command: APDU | bytes) -> Response:
        asked = command.to_bytes() if isinstance(command, APDU) else bytes(command)

        started = time.perf_counter()
        mutated_by: list[str] = []

        current_cmd = asked
        for node_id, transform in self._transforms:
            rewritten = _as_bytes(transform.on_command(current_cmd))
            if rewritten != current_cmd:
                mutated_by.append(node_id)
            current_cmd = rewritten

        card_response = self._send(current_cmd)
        current_resp = _response_bytes(card_response)

        for node_id, transform in reversed(self._transforms):
            rewritten = _as_bytes(transform.on_response(current_cmd, current_resp))
            if rewritten != current_resp and node_id not in mutated_by:
                mutated_by.append(node_id)
            current_resp = rewritten

        elapsed_ms = (time.perf_counter() - started) * 1000.0
        self._seq += 1
        trace = ExchangeTrace(
            seq=self._seq,
            asked=asked,
            command=to_apdu(current_cmd),
            response=_response_from_bytes(current_resp),
            mutated_by=tuple(mutated_by),
            elapsed_ms=elapsed_ms,
        )
        self.exchanges.append(trace)
        if self._on_event is not None:
            # Sink no-bloqueante: un listener que se cae o se atasca no
            # frena la tarjeta — el mismo principio que el doc cita de
            # Plexus. Se traga la excepción a propósito.
            try:
                self._on_event(trace)
            except Exception:  # noqa: BLE001 - un observador no debe tumbar la cadena
                pass
        return trace.response


# ---------------------------------------------------------------------------
# Adaptadores de nodo (relaygraph.Node -> objeto concreto)
# ---------------------------------------------------------------------------
class _MutationTransform:
    """Adapta `core.mutations` a un nodo de la cadena.

    Usa directamente las funciones puras `apply_command`/`apply_response`
    (las mismas que `mutating()` orquesta) en vez de envolver un `Transceiver`
    completo: aquí la tarjeta la llama el `Chain`, no este nodo. Mantiene el
    único estado de sesión que esas funciones necesitan — el último PDOL
    visto (tag 9F38 del FCI) — igual que el closure de `mutating()`.
    """

    def __init__(self, config: dict) -> None:
        self._config = mutations.MutationConfig.from_dict(_playbook_dict(config))
        if any(inj.enabled for inj in self._config.injections):
            raise RelayError(
                "este nodo de mutación trae inyecciones (`injections`) en su "
                "playbook, pero el catálogo no le da un puerto fuera de "
                "banda — solo el nodo 'inject' lo tiene. Muévelas a un nodo "
                "'inject' aparte, cableado a la tarjeta."
            )
        self._pdol: list[tuple[str, int]] = list(self._config.pdol_dol)

    def on_command(self, command: bytes) -> bytes:
        apdu = to_apdu(command)
        new_apdu, _notes = mutations.apply_command(apdu, self._config, pdol=self._pdol)
        return new_apdu.to_bytes()

    def on_response(self, command: bytes, response: bytes) -> bytes:
        apdu = to_apdu(command)
        resp = _response_from_bytes(response)
        new_pdol = _pdol_from_response(resp)
        if new_pdol is not None:
            self._pdol = list(new_pdol)
        try:
            new_resp, _notes = mutations.apply_response(resp, apdu.ins, self._config)
        except ValueError:
            # Una regla mal formada no debe tumbar el intercambio en vivo
            # (misma degradación que `mutations.mutating()`).
            new_resp = resp
        return _response_bytes(new_resp)


def _playbook_dict(config: dict) -> dict:
    """El campo `playbook` del catálogo es `kind="yaml"`: puede llegar como
    dict ya parseado o como texto YAML. Perezoso: solo importa `yaml` si de
    verdad hace falta (EMVy no depende de PyYAML en su core)."""
    raw = config.get("playbook")
    if raw is None:
        return {}
    if isinstance(raw, dict):
        return raw
    text = str(raw).strip()
    if not text:
        return {}
    try:
        import yaml  # type: ignore
    except ImportError as exc:
        raise RelayError(
            "el playbook de este nodo de mutación es texto YAML, y leerlo "
            "requiere PyYAML (`pip install pyyaml`)."
        ) from exc
    try:
        parsed = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise RelayError(f"el playbook no es YAML válido: {exc}") from exc
    if not isinstance(parsed, dict):
        raise RelayError(
            f"un playbook es un mapeo de reglas; este es {type(parsed).__name__}."
        )
    return parsed


def _pdol_from_response(response: Response) -> list[tuple[str, int]] | None:
    """El PDOL (tag 9F38) de una respuesta SELECT, si lo trae — para que las
    mutaciones de PDOL del siguiente GPO sepan dónde cae cada campo. Misma
    lógica que `mutations._update_pdol_from_response`, reescrita aquí para no
    depender de un nombre privado de otro módulo."""
    if not response.data:
        return None
    node = tlv.parse(response.data).find("9F38")
    if node is None or not node.value:
        return None
    return tlv.parse_dol(node.value)


class _InterceptTransform:
    """Adapta `core.intercept` (el DSL `cmd/resp set-tag|set-sw|replace`)."""

    def __init__(self, config: dict) -> None:
        text = str(config.get("rules") or "")
        rules, errors = intercept.parse_rules(text)
        if errors:
            raise RelayError(
                "las reglas de este nodo intercept no son válidas: "
                + "; ".join(errors)
            )
        self._rules = rules

    def on_command(self, command: bytes) -> bytes:
        apdu = to_apdu(command)
        new_apdu, _notes = intercept.apply_command(apdu, self._rules)
        return new_apdu.to_bytes()

    def on_response(self, command: bytes, response: bytes) -> bytes:
        apdu = to_apdu(command)
        resp = _response_from_bytes(response)
        new_resp, _notes = intercept.apply_response(resp, self._rules, apdu.ins)
        return _response_bytes(new_resp)


class _TraceTransform:
    """Registra cada intercambio sin tocarlo; opcionalmente lo vuelca a
    disco. `detail="raw"` escribe un hexlog (`core.sessionlog.to_hexlog`,
    sesiones detectadas con `split_sessions`); `tlv`/`annotated` escriben el
    volcado legible de `core.apduprint.format_exchange` (que ya decodifica
    TLV y categoriza el status word — "annotated" y "tlv" solo difieren en
    que el catálogo los distingue de cara al usuario; este adaptador produce
    el mismo texto completo para ambos, que ya es la vista más rica que hay)."""

    DETAILS = ("raw", "tlv", "annotated")

    def __init__(self, config: dict) -> None:
        detail = str(config.get("detail") or "tlv")
        if detail not in self.DETAILS:
            raise RelayError(
                f"detalle de traza desconocido: {detail!r} (usa "
                f'{"/".join(self.DETAILS)}).'
            )
        self.detail = detail
        self.path = str(config.get("path") or "").strip() or None
        self.log: list[LogExchange] = []

    def on_command(self, command: bytes) -> bytes:
        return command

    def on_response(self, command: bytes, response: bytes) -> bytes:
        self.log.append(
            LogExchange(to_apdu(command), _response_from_bytes(response), 0.0)
        )
        return response

    def close(self) -> None:
        if not self.path or not self.log:
            return
        out = Path(self.path)
        out.parent.mkdir(parents=True, exist_ok=True)
        with out.open("a", encoding="utf-8") as fh:
            if self.detail == "raw":
                for session in sessionlog.split_sessions(self.log):
                    fh.write(sessionlog.to_hexlog(session))
            else:
                for ex in self.log:
                    fh.write(apduprint.format_exchange(ex))
                    fh.write("\n\n")


class _InjectTransform:
    """Dispara un APDU extra hacia la tarjeta alrededor de un INS disparador.

    `card_send` es la tarjeta **cruda** (el `send` de `_build_card`, antes de
    cualquier otro transform) — el puerto fuera de banda del catálogo llega
    "derecho a la tarjeta, saltándose todo lo que hay después de este nodo",
    igual que la línea punteada de Plexus.
    """

    WHENS = ("before_command", "after_response")

    def __init__(self, config: dict, *, card_send: Transceiver) -> None:
        trigger = str(config.get("trigger_ins") or "AE").strip() or "AE"
        try:
            self.trigger = int(trigger, 16) & 0xFF
        except ValueError as exc:
            raise RelayError(f"INS disparador inválido: {trigger!r}") from exc

        payload = str(config.get("apdu") or "").strip()
        if not payload:
            raise RelayError("este nodo de inyección no tiene APDU configurado.")
        try:
            self.payload = from_hex(payload)
        except ValueError as exc:
            raise RelayError(f"el APDU a inyectar no es hex válido: {payload!r}") from exc

        when = str(config.get("when") or "after_response")
        if when not in self.WHENS:
            raise RelayError(
                f"'when' de inyección desconocido: {when!r} (usa "
                f'{"/".join(self.WHENS)}).'
            )
        self.when = when
        self.repeat = bool(config.get("repeat", False))
        self._send = card_send
        self.fired = 0
        self.last_response: Response | None = None
        self._spent = False

    def on_command(self, command: bytes) -> bytes:
        if self.when == "before_command" and self._should_fire(command):
            self._fire()
        return command

    def on_response(self, command: bytes, response: bytes) -> bytes:
        if self.when == "after_response" and self._should_fire(command):
            self._fire()
        return response

    def _should_fire(self, command: bytes) -> bool:
        if self._spent and not self.repeat:
            return False
        return len(command) >= 2 and command[1] == self.trigger

    def _fire(self) -> None:
        self._spent = True
        self.fired += 1
        self.last_response = self._send(self.payload)


class _BreakpointTransform:
    """Cuenta los APDUs que coincidan; **no** detiene la cadena.

    Un punto de ruptura real (la consola lo libera a mano) necesita un
    operador en vivo; un `run_graph()` headless que se quedara esperando esa
    consola colgaría para siempre — peor que dejarlo pasar. Se deja el hueco
    (`hits`) para cuando haya una consola de verdad (fase GUI, P3) que sepa
    pausar y liberar; hasta entonces es deliberadamente un no-op observado.
    """

    def __init__(self, config: dict) -> None:
        match = str(config.get("match_ins") or "").strip()
        self.match: int | None = None
        if match:
            try:
                self.match = int(match, 16) & 0xFF
            except ValueError as exc:
                raise RelayError(f"INS de ruptura inválido: {match!r}") from exc
        self.hits = 0

    def on_command(self, command: bytes) -> bytes:
        if (self.match is None or (len(command) >= 2 and command[1] == self.match)):
            self.hits += 1
        return command

    def on_response(self, command: bytes, response: bytes) -> bytes:
        return response


def _build_transform(node: relaygraph.Node, *, card_send: Transceiver) -> TransformNode:
    if node.type == "mutation":
        return _MutationTransform(node.config)
    if node.type == "intercept":
        return _InterceptTransform(node.config)
    if node.type == "trace":
        return _TraceTransform(node.config)
    if node.type == "inject":
        return _InjectTransform(node.config, card_send=card_send)
    if node.type == "breakpoint":
        return _BreakpointTransform(node.config)
    raise RelayError(
        f'{node.name}: el tipo de nodo "{node.type}" no tiene un transform '
        "en este motor offline."
    )


def _build_card(node: relaygraph.Node, *, card_send: Transceiver | None) -> Transceiver:
    if node.type == "capture":
        path = str(node.config.get("path") or "").strip()
        if not path:
            raise RelayError(f"{node.name}: no tiene fichero de captura seleccionado.")
        strict = bool(node.config.get("strict", True))
        # Import perezoso: `core` no depende de `session` al cargar el
        # módulo (mismo patrón que `mutations.preview_dump`, que importa
        # `session.model` dentro de la función). La única E/S de este
        # fichero es esta — leer la captura — igual que `relaygraph.Graph
        # .load()` ya lee el propio grafo desde `core`.
        from ..session.recorded import from_capture_file

        try:
            return from_capture_file(path, strict=strict)
        except OSError as exc:
            raise RelayError(f"{node.name}: no se pudo leer {path!r}: {exc}") from exc
    if node.type == "pcsc":
        if card_send is None:
            raise RelayError(
                f"{node.name}: el nodo pcsc necesita un lector real — pasa "
                "`card_send` a `run_graph()`. Este motor no abre hardware "
                "por sí mismo (ver readers.registry.open_device)."
            )
        return card_send
    raise RelayError(
        f'{node.name}: el tipo de nodo "{node.type}" no tiene una tarjeta '
        "en este motor offline."
    )


class Probe:
    """Terminal: corre el flujo EMV real de `core.emv` sobre la cadena.

    No reimplementa el descubrimiento — llama exactamente a las mismas
    funciones que usaría una captura con hardware real
    (`discover`/`select_application`/`get_processing_options`/
    `read_afl_records`, y en profundidad `deep` también la fuerza bruta de
    AIDs y `sweep_records`), tratando `chain.transmit` como el `Transceiver`
    que en efecto es. Es lo que convierte "una captura y algunos transforms"
    en un grafo que de verdad hace algo, sin tarjeta ni lector.

    La fuerza bruta de AIDs (`discover(..., brute=True)`) queda reservada a
    `deep`: en `quick`/`standard` dispara una treintena de SELECT contra
    cualquier tarjeta que no los conozca (6A82 en cada uno) — contra una
    captura grabada eso agota enseguida las entradas que de verdad importan
    (ver las capas de `session.recorded.RecordedCard`).
    """

    DEPTHS = ("quick", "standard", "deep")

    def __init__(self, config: dict) -> None:
        depth = str(config.get("depth") or "standard")
        if depth not in self.DEPTHS:
            raise RelayError(
                f"profundidad de sonda desconocida: {depth!r} (usa "
                f'{"/".join(self.DEPTHS)}).'
            )
        self.depth = depth
        self.apps: list[Application] = []
        self._chain: Chain | None = None

    def drive(self, chain: Chain, stop: Callable[[], bool]) -> None:
        self._chain = chain
        if stop():
            return
        send = chain.transmit
        discovered = discover(send, brute=(self.depth == "deep"))
        for base in discovered:
            if stop():
                return
            app = select_application(send, base.aid)
            if not app.fci:
                continue
            if self.depth == "quick":
                self.apps.append(app)
                continue
            _, app = get_processing_options(send, app)
            app = read_afl_records(send, app)
            if self.depth == "deep":
                app = merge_records(app, sweep_records(send))
            self.apps.append(app)

    def summary(self) -> list[str]:
        sent = len(self._chain.exchanges) if self._chain is not None else 0
        if not self.apps:
            return [f"sonda {self.depth}: {sent} comando(s), ninguna app seleccionada."]
        lines = [f"sonda {self.depth}: {sent} comando(s), {len(self.apps)} app(s)."]
        for app in self.apps:
            label = f" ({app.label})" if app.label else ""
            lines.append(f"  {app.aid}{label}: {len(app.records)} registro(s)")
        return lines


class VpcdRelay:
    """Terminal: sirve la cadena como tarjeta virtual al SO vía `vpcd`.

    Al contrario que `Probe` (que ella misma conduce el flujo EMV), aquí
    quien pregunta es el SO al otro lado de la conexión TCP con `vpcd` —
    `drive()` solo bombea sus C-APDUs a través de la cadena
    (`chain.transmit`, terminal→tarjeta con todos los transforms de por
    medio) hasta que `stop()` o la conexión lo corten. Importa
    `readers.vpcd` de forma perezosa, dentro de `drive`, para que `core` no
    dependa de `readers` al cargar el módulo — mismo patrón que el import
    perezoso de `session.recorded` en `_build_card`.

    `config["connect"]`, si se da, es el mismo `connect(host, port)`
    inyectable de `vpcd.serve()` — no es un campo del catálogo (`relaynodes`
    no lo expone: un grafo YAML/GUI nunca trae un callable), es la vía por la
    que los tests sustituyen el socket real por uno falso sin tocar la red
    (ver `tests/test_vpcd.py`).
    """

    def __init__(self, config: dict) -> None:
        self.host = str(config.get("host") or "localhost").strip() or "localhost"
        raw_port = config.get("port")
        try:
            self.port = int(raw_port) if raw_port not in (None, "") else 35963
        except (TypeError, ValueError) as exc:
            raise RelayError(f"puerto vpcd inválido: {raw_port!r}") from exc
        atr_hex = str(config.get("atr") or "").strip()
        try:
            self._atr = from_hex(atr_hex) if atr_hex else None
        except ValueError as exc:
            raise RelayError(f"ATR configurado no es hex válido: {atr_hex!r}") from exc
        connect = config.get("connect")
        self._connect = connect if callable(connect) else None
        self._exchanges = 0

    def drive(self, chain: Chain, stop: Callable[[], bool]) -> None:
        from ..readers import vpcd

        atr = self._atr if self._atr is not None else vpcd.DEFAULT_ATR

        def on_event(_payload_in: bytes, _out: bytes | None) -> None:
            self._exchanges += 1

        vpcd.serve(
            chain.transmit,
            host=self.host,
            port=self.port,
            atr=atr,
            on_event=on_event,
            stop=stop,
            connect=self._connect,
        )

    def summary(self) -> list[str]:
        return [
            f"relay vpcd {self.host}:{self.port}: {self._exchanges} intercambio(s)."
        ]


def _build_terminal(node: relaygraph.Node) -> TerminalNode:
    if node.type == "probe":
        return Probe(node.config)
    if node.type == "relay":
        return VpcdRelay(node.config)
    raise RelayError(
        f'{node.name}: el tipo de nodo "{node.type}" no tiene una terminal '
        "en este motor offline."
    )


# ---------------------------------------------------------------------------
# El ejecutor headless
# ---------------------------------------------------------------------------
def run_graph(
    graph: relaygraph.Graph,
    *,
    card_send: Transceiver | None = None,
    on_event: Callable[[ExchangeTrace], None] | None = None,
    devices: Iterable[relaygraph.Device] = (),
    stop: Callable[[], bool] | None = None,
) -> RunResult:
    """Corre un grafo de principio a fin, sin hardware salvo que `card_send`
    lo traiga.

    Revalida el grafo (nunca confía en que quien llama ya lo hizo — mismo
    principio que el `Engine` de Plexus: "el runtime revalida, nunca confía
    en el editor") y se niega ante cualquier `Problem` de nivel error antes
    de construir un solo nodo. Con el grafo limpio, liga cada nodo en el
    orden de la cadena (`relaygraph.chain()`), construye el `Chain` y deja
    que la terminal la conduzca; cada intercambio se emite a `on_event` (si
    se dio uno) de forma no bloqueante. `stop` (por defecto `lambda: False`,
    mismo comportamiento de siempre) se pasa tal cual a `terminal.drive()`:
    una terminal que corre indefinidamente (p.ej. `VpcdRelay`, que sirve la
    cadena mientras el SO mande APDUs) lo consulta entre tramas para saber
    cuándo parar; `Probe` simplemente lo ignora salvo entre apps.

    Con un nodo `capture` de tarjeta (el camino por defecto) esto corre con
    **cero hardware**: ni hace falta un lector conectado ni una tarjeta
    presente — es exactamente el rig `probe → mutation → capture` que este
    doc cita como el que no necesita esperar al relay en vivo.
    """
    problems = relaygraph.validate(graph, devices)
    blocking = [p for p in problems if p.blocking]
    if blocking:
        raise RelayError(blocking[0].message)

    steps = relaygraph.chain(graph)
    if len(steps) < 2:
        raise RelayError(
            "no hay una cadena completa: un grafo necesita algo que "
            "pregunte y algo que conteste."
        )

    head, tail, middle = steps[0], steps[-1], steps[1:-1]

    terminal = _build_terminal(head)
    card = _build_card(tail, card_send=card_send)

    transforms: list[tuple[str, TransformNode]] = [
        (node.id, _build_transform(node, card_send=card)) for node in middle
    ]

    chain_obj = Chain(card, transforms, on_event=on_event)

    try:
        terminal.drive(chain_obj, stop or (lambda: False))
    finally:
        for _, transform in transforms:
            closer = getattr(transform, "close", None)
            if closer is not None:
                try:
                    closer()
                except Exception:  # noqa: BLE001 - cerrar nunca debe tapar el run
                    pass

    summarise = getattr(terminal, "summary", None)
    summary = tuple(summarise()) if summarise is not None else ()

    return RunResult(
        graph_name=graph.name,
        node_order=tuple(n.id for n in steps),
        exchanges=tuple(chain_obj.exchanges),
        warnings=tuple(p for p in problems if not p.blocking),
        summary=summary,
    )
