# Plexus → EMVyController

Análisis del proyecto **Plexus** (Salvador Mendoza — `github.com/salmg/Plexus`,
checkout local en [`tmp/plexus/`](../../tmp/plexus/)) frente a lo que EMVy Controller
ya hace, con la propuesta de qué portar y cómo encaja en la arquitectura "núcleo
puro, efectos en los bordes".

> Hermano de este doc: [nfcopy.md](nfcopy.md). El análisis de ATRIUM (sobre el que
> Plexus se construye) vive en [`docs/atrium/`](../atrium/README.md); léelo antes
> — Plexus **es** una capa de orquestación sobre ATRIUM.

## Qué es Plexus en una frase

Un **editor de grafos de nodos** (canvas React) + **runtime headless** (Python) para
**ataques de relay** a tarjetas, construido como capa fina sobre **ATRIUM** (submódulo
`vendor/atrium`). Un grafo describe una cadena `terminal → [transforms…] → tarjeta`;
el runtime liga cada nodo a hardware real (o a una captura) y bombea APDUs por la
cadena, emitiendo una traza en vivo. Backend Python y UI React comparten **un único
catálogo de tipos de nodo** (`schema/catalogue.json`) para no discrepar nunca sobre
qué significa un grafo.

## La idea central (lo que vale la pena portar)

**Un grafo es una cadena-DAG de puertos tipados; el motor compone los transforms
alrededor de una tarjeta en un solo `Chain.transmit(apdu)→bytes`, y un nodo
"terminal" invierte el control *conduciendo* esa cadena.**

Tres conceptos, todos **hardware-free** y **agnósticos de ATRIUM**:

1. **Modelo puerto/rol/canal** (`plexus/graph.py`). Una arista es una *conversación*,
   no un push. Los puertos llevan **rol** (`requester` = yo pregunto / `responder` =
   yo respondo) sobre un **canal** (`apdu` o `iso8583`). Una arista es legal si dos
   puertos **comparten canal** y tienen **roles opuestos**. Reglas de validación
   (devuelve `Problem`s ordenados, errores primero):
   - sin auto-aristas; ambos puertos deben existir; canales deben coincidir; roles
     deben ser opuestos; **una conversación por puerto** (salvo el puerto `oob`);
     **sin ciclos** (DFS 3-color); **exactamente una cadena** (≥2 raíces requester =
     error `two-chains`); requester sin cablear = error; responder sin cablear =
     aviso; device sin seleccionar/presente/duplicado = error; enlace entre
     máquinas sin pairing = aviso; terminal contactless con latencia ≥60 ms = aviso.
2. **Motor `Chain` + 3 Protocols** (`plexus/ports.py`, ~260 líneas). `Chain` envuelve
   `card + [transforms]` en un `transmit(apdu)`: corre los transforms **outward-in**
   en el comando, llama `card.transmit`, luego **inward-out** en la respuesta (cada
   transform "abraza" el mismo intercambio). Los 3 Protocols:
   - `CardNode` = `connect/get_atr/transmit/disconnect` (= `CardTransport` de atrium)
   - `TransformNode` = `on_command(apdu)` + `on_response(cmd,resp)` (= hooks del
     `MutationEngine` de atrium)
   - `TerminalNode` = `drive(channel, stop)` — **dueño del bucle** (invierte control)
3. **Catálogo como única fuente de verdad**: un JSON generado desde la UI y leído por
   ambos lados, para que editor y runtime no deriven.

## El mapeo a EMVy es casi 1:1

Plexus no inventó esas formas: **renombró** las de atrium. Y resulta que **EMVy ya
las tiene**:

| Nodo Plexus | Pieza equivalente en EMVy hoy |
|---|---|
| `transform: mutation` (MutationEngine atrium) | `core/mutations.py` (`mutating()`, hooks `apply_command`/`apply_response`) |
| `transform: trace` | `session/recorder.py` + `core/sessionlog.py` + `core/apduprint.py` |
| `transform: intercept` (implícito) | `core/intercept.py` (`intercepting()`) |
| `card: capture` (`RecordedCardTransport`) | `tests/fakecard.py` (hoy solo en tests) |
| `card: pcsc` / cualquier lector | cualquier `send: Transceiver` de `readers/` |
| `terminal: probe` (SELECT PPSE→AID→GPO→READ) | `core/emv.py` (discover/select/GPO/AFL) |
| `terminal: simtrace2` (relay vpcd) | **falta** (= Fase 1 de [`atrium/05`](../atrium/05-relay-mitm-y-hardware.md)) |
| `transform: inject` / `breakpoint` / `swtx` | parciales (`inject` ~ inyecciones de mutations) |

El contrato **`Transceiver = Callable[[APDU|bytes], Response]`** de EMVy es
exactamente el `transmit` que `Chain` necesita. `mutating()`/`intercepting()` ya
tienen el contrato `on_command`/`on_response`. Es decir: EMVy tiene las piezas
sueltas que Plexus **compone en un grafo**.

## La dependencia que condiciona todo

El **relay en vivo** (el motivo de Plexus) necesita un **segundo extremo**: un nodo
terminal que conduzca tráfico real (`simtrace2`/vpcd) o un transporte NFCGate. EMVy
**no** tiene aún el motor relay vpcd (es la Fase 1 pendiente de
[`atrium/05`](../atrium/05-relay-mitm-y-hardware.md), que no se ha hecho).

**Pero** el rig estrella de Plexus **no necesita hardware**: `probe → mutation →
capture` (ver el ejemplo `examples/probe-a-capture.plexus.yaml`, el que conduce su
propia suite de tests). Eso EMVy **sí** lo puede ejecutar hoy con sus piezas
existentes. Así que se puede portar el grafo en modo **offline** primero, y enchufar
el relay vivo después, cuando exista el vpcd.

## En EMVy hoy

- Piezas sueltas (mutaciones, intercept, recorder, emv flow, lectores) **sin un
  compositor de cadenas** que las una declarativamente.
- `core/intercept.py` y `core/mutations.py` ya tienen el contrato, pero se aplican
  ad-hoc (al `send` de una pestaña), no como nodos de un grafo reutilizable.
- UI: TUI (Textual) + GUI (PySide6) con paridad. El doc
  [`atrium/README`](../atrium/README.md) ya decidió **no** portar un tercer frontend
  web — así que **no** se porta la app React de Plexus.

## Propuesta para EMVy

**Fase P1 — Modelo de grafo puro (core, 100% testeable offline).**
- **`emvy/core/relaygraph.py`** (NUEVO, puro): dataclasses `Node/Edge/Port/Graph` +
  `validate()` con las reglas de puerto/rol/canal de arriba + round-trip YAML.
  Espejo directo de `plexus/graph.py`, sin IO ni hardware.
- Catálogo de nodos (`core/relaynodes.py` o un dict/JSON) con los tipos mapeados a
  piezas reales de EMVy (probe, mutation, trace, intercept, inject, capture, pcsc,
  breakpoint), cada uno con sus puertos (`requester`/`responder`) y campos.
- Tests: validación (canal, roles, ciclos, una-cadena), round-trip YAML, cadena
  mínima. Base `tests/test_relaygraph.py`.

**Fase P2 — Motor `Chain` sobre el `Transceiver` (core + readers).**
- **`emvy/core/relaychain.py`** (NUEVO): `Chain(card_send, transforms)` → `transmit()`
  (outward-in / inward-out); `drive(chain, stop)` para el terminal. Transforms =
  adaptadores a `mutating()`/`intercepting()`; card = cualquier `send`.
- **Formalizar "captura como tarjeta virtual"**: hoy vive en `tests/fakecard.py`;
  convertirlo en un backend abierto en `readers/registry.py` (el `recorded` de
  atrium/Plexus) permite demo, desarrollo de UI y rejugar engagements **sin
  tarjeta**. Matching por capas (exacto → CLA/INS/P1/P2 → INS → 6D00).
- **CLI headless** (como `plexus check/show/run`): `emvy relay-graph check|show|run
  <file.yaml>`. `run` bombea la cadena e imprime la traza con el APDU printer.
- Terminal `relay` (vpcd) queda como **extensión** para cuando se haga la Fase 1 de
  atrium — el grafo ya lo contempla como tipo de nodo pendiente.

**Fase P3 — Panel GUI mínimo (PySide6).** *(Alcance elegido: mínimo YAML + traza.)*
- Pestaña/sub-pestaña **"Relay"** en la GUI: **editor de YAML** del grafo +
  **validación en vivo** (reusa `relaygraph.validate()`, pinta los `Problem`s) +
  botón **Ejecutar** que conduce la cadena y vuelca la traza en la **consola cruda
  existente** (señal `apdu_event`) — igual que Plexus usa xterm, pero sin widget
  nuevo. Sin canvas de nodos drag-and-drop (se deja como posible iteración futura).
- Encaja en la arquitectura actual sin dependencias nuevas (no `@xyflow`, no React).

## Qué **no** portar

- **La app React** (`ui/`, `@xyflow/react`, `@xterm`, zustand): EMVy ya tiene dos
  frontends; un tercero es deuda. Se reusa la *idea* (grafo + traza en vivo) en la
  GUI PySide6.
- **El servidor FastAPI/WebSocket** (`plexus/api/`): existe para alimentar la SPA. En
  EMVy la GUI llama al core directo (vía `gui/worker.py`), no hay socket.
- **El acoplamiento a atrium** (`plexus/adapters/atrium.py`): EMVy reimplementa las
  piezas en su propio `core` puro; no se vendoriza atrium.
- **Nodos host ISO 8583** (`plexus/nodes/host.py`): en Plexus están **sin
  implementar** (lanzan al construir). EMVy ya tiene su capa host en
  `payments/switch.py`; no se mezcla con el grafo APDU.

## Lo que sí vale la pena copiar literalmente

- El **sandbox de workspace** (`plexus/nodes/paths.py`, `resolve_read/resolve_write`):
  si EMVy acepta grafos YAML externos (untrusted), confinar las rutas de fichero que
  un nodo nombra al directorio del proyecto es una primitiva de seguridad pequeña y
  valiosa.
- El principio **"el runtime revalida, nunca confía en el editor"** (el `Engine`
  re-corre `validate()` antes de tocar hardware): aplica igual al `run` de la CLI/GUI.
- El **Sink no-bloqueante** (un listener lento nunca debe frenar la tarjeta): en EMVy
  se traduce a emitir la traza por señal/`on_event` sin bloquear el `send`.

## Esfuerzo estimado

- **P1** ≈ 300–400 líneas (modelo + validación + catálogo) + tests. Autocontenido,
  sin hardware — se puede hacer y mergear aislado.
- **P2** ≈ 250–350 líneas (Chain + adaptadores de nodo + backend recorded) + CLI +
  tests con `fakecard`.
- **P3** ≈ 150–250 líneas de GUI (editor YAML + validación + wiring a la consola).

## Por qué sí

Le da a las piezas que EMVy ya tiene (mutaciones, intercept, recorder, emv flow,
lectores) un **modelo declarativo que las compone** y que es reproducible,
versionable (YAML en el proyecto) y testeable offline. El rig `probe → mutation →
capture` funciona **sin hardware** desde el día uno, y deja la cadena **lista** para
enchufar el relay vpcd en vivo cuando se implemente la Fase 1 de atrium — que es
exactamente la secuencia que Plexus demuestra.
