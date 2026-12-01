"""Tools del agente LLM: funciones puras-en-el-borde sobre las capacidades ya
existentes de EMVy (fingerprint, intel DB, mutaciones/playbooks, PoCs, logs de
sesión). Cada tool es de solo lectura salvo que se indique lo contrario, y las
que escriben (`record_attack_result`, `run_poc`) respetan
`AgentContext.dry_run`/`AgentContext.allow_write` — nunca escriben "a ciegas".

Diseño: un `Tool` es (nombre, descripción, JSON Schema de parámetros, y un
`run(ctx, **kwargs) -> str`) que el modelo invoca; `dispatch()` ejecuta uno
capturando cualquier excepción en un string legible (el bucle del agente
—`emvy.agent.agent.run_agent`— nunca debe tumbarse por un fallo de tool).
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from ..core import intel as intelmod
from ..core import playbooks as playbooksmod
from ..core.apdu import Transceiver
from ..core.fingerprint import CardProfile, profile_from_dump, summary_lines
from ..core.mutations import MutationConfig, preview_dump
from ..project.model import Project
from ..session.model import CardDump
from .provider import ToolCall


class ToolError(RuntimeError):
    """Error controlado de una tool (datos faltantes, proyecto ausente...)."""


@dataclass(frozen=True)
class AgentContext:
    """Todo lo que las tools necesitan, inyectado desde fuera (sin estado
    global): el proyecto activo (o None), la captura/tarjeta sobre la que
    trabajar, un `send` opcional hacia un lector en vivo, y los límites de
    seguridad que gobiernan las tools que escriben."""

    project: Project | None = None
    capture: CardDump | None = None          # session.model.CardDump
    card: object | None = None               # payments.emvcard.EmvCard (para PoCs)
    send: Transceiver | None = None          # lector en vivo, si hay uno conectado
    dry_run: bool = True
    allow_write: bool = False


@dataclass(frozen=True)
class Tool:
    """Una tool expuesta al modelo: nombre, descripción, JSON Schema de sus
    parámetros y el callable que la ejecuta (`run(ctx, **kwargs) -> str`)."""

    name: str
    description: str
    parameters: dict
    run: Callable[..., str]


# ---------------------------------------------------------------------------
# Helpers internos
# ---------------------------------------------------------------------------
def _require_capture(ctx: AgentContext) -> CardDump:
    if ctx.capture is None:
        raise ToolError(
            "No hay una captura activa en el contexto (ctx.capture); "
            "captura una tarjeta antes de usar esta tool."
        )
    return ctx.capture


def _require_project(ctx: AgentContext) -> Project:
    if ctx.project is None:
        raise ToolError("No hay proyecto activo en el contexto (ctx.project).")
    return ctx.project


def _profile(ctx: AgentContext, aid: str | None = None) -> CardProfile:
    dump = _require_capture(ctx)
    profile = profile_from_dump(dump, aid=aid or None)
    if profile is None:
        raise ToolError(
            "La captura activa no tiene datos de aplicación EMV que perfilar."
        )
    return profile


def _project_variables(project: Project) -> dict[str, str]:
    from ..project import store

    return {v.name: v.value for v in store.load_project_variables(project)}


# ---------------------------------------------------------------------------
# fingerprint_card
# ---------------------------------------------------------------------------
def _fingerprint_card(ctx: AgentContext, aid: str = "") -> str:
    profile = _profile(ctx, aid or None)
    lines = summary_lines(profile)
    if ctx.project is not None:
        from ..project.inteldb import IntelDB

        with IntelDB(ctx.project) as db:
            row = db.upsert_card(profile)
        lines.append(
            f"Intel DB: vista {row.times_seen} vez/veces en este proyecto "
            f"(primera {row.first_seen}, última {row.last_seen})."
        )
    return "\n".join(lines)


TOOL_FINGERPRINT_CARD = Tool(
    name="fingerprint_card",
    description=(
        "Calcula el perfil normalizado (CardProfile) y el hash estable de la "
        "tarjeta de la captura activa, y lo registra/actualiza en la intel DB "
        "del proyecto si hay uno activo. Úsalo primero, antes de recomendar "
        "ataques o consultar intel."
    ),
    parameters={
        "type": "object",
        "properties": {
            "aid": {
                "type": "string",
                "description": (
                    "AID de la aplicación a perfilar (hex). Opcional: por "
                    "defecto la primera aplicación de la captura."
                ),
            }
        },
        "required": [],
    },
    run=_fingerprint_card,
)


# ---------------------------------------------------------------------------
# recommend_attacks
# ---------------------------------------------------------------------------
def _format_recommendations(recs: list[intelmod.Recommendation]) -> str:
    if not recs:
        return "Sin recomendaciones (sin ataques aplicables)."
    lines = []
    for r in recs:
        combo = f" [{r.combo}]" if r.combo else ""
        relay = " (requiere relay NFC, aún no integrado en EMVy)" if r.requires_relay else ""
        tried = f" — probado antes: {r.tried.result}" if r.tried else ""
        lines.append(f"{r.attack_id}{combo}: {r.title}{relay} — {r.reason}{tried}")
    return "\n".join(lines)


def _recommend_attacks(ctx: AgentContext, hash: str = "", limit: int = 5) -> str:
    limit = int(limit or 5)
    if hash:
        project = _require_project(ctx)
        from ..project.inteldb import IntelDB

        with IntelDB(project) as db:
            recs = db.recommend_for(hash, limit=limit)
        if not recs:
            return f"Sin recomendaciones: no se conoce el hash {hash!r} en este proyecto."
        return _format_recommendations(recs)

    profile = _profile(ctx)
    outcomes: list[intelmod.AttackOutcome] = []
    if ctx.project is not None:
        from ..project.inteldb import IntelDB

        with IntelDB(ctx.project) as db:
            if db.get_card(profile.hash) is not None:
                outcomes = [o.to_outcome() for o in db.outcomes_for(profile.hash)]
    recs = intelmod.recommend(profile, outcomes, limit=limit)
    return _format_recommendations(recs)


TOOL_RECOMMEND_ATTACKS = Tool(
    name="recommend_attacks",
    description=(
        "Recomienda hasta `limit` ataques del catálogo ATTACK-1..11 para la "
        "tarjeta actual (o para un hash ya conocido en la intel DB), en el "
        "mismo orden de prioridad que `core.intel.recommend`: parciales "
        "primero, luego los que casan con el perfil, luego piezas de COMBO "
        "cuyo prerrequisito tuvo éxito, y relleno canónico."
    ),
    parameters={
        "type": "object",
        "properties": {
            "hash": {
                "type": "string",
                "description": (
                    "Hash (o prefijo) de una tarjeta ya registrada en la "
                    "intel DB. Opcional: por defecto usa la captura activa."
                ),
            },
            "limit": {
                "type": "integer",
                "description": "Máximo de recomendaciones a devolver (por defecto 5).",
            },
        },
        "required": [],
    },
    run=_recommend_attacks,
)


# ---------------------------------------------------------------------------
# load_card_intel
# ---------------------------------------------------------------------------
def _load_card_intel(ctx: AgentContext, hash: str = "") -> str:
    project = _require_project(ctx)
    from ..project.inteldb import IntelDB

    with IntelDB(project) as db:
        row = None
        if hash:
            row = db.get_card(hash) or db.find_card(hash)
        else:
            profile = _profile(ctx)
            row = db.get_card(profile.hash)
        if row is None:
            return f"Sin registro en la intel DB para {hash or '(tarjeta actual)'}."
        outcomes = db.outcomes_for(row.hash)

    lines = [
        f"Hash         : {row.hash}",
        f"Vista        : {row.times_seen} vez/veces "
        f"(primera {row.first_seen}, última {row.last_seen})",
    ]
    if row.notes:
        lines.append(f"Notas        : {row.notes}")
    lines.extend(summary_lines(row.profile))
    if outcomes:
        lines.append("Outcomes registrados:")
        for o in outcomes:
            detail = f" — {o.notes}" if o.notes else ""
            lines.append(f"  {o.attack_id}: {o.result}{detail}")
    else:
        lines.append("Outcomes registrados: ninguno todavía.")
    return "\n".join(lines)


TOOL_LOAD_CARD_INTEL = Tool(
    name="load_card_intel",
    description=(
        "Carga el perfil, notas y outcomes previos (éxito/parcial/fallo/"
        "bloqueado/error por ataque) de una tarjeta de la intel DB del "
        "proyecto. Sin `hash` usa la tarjeta de la captura activa."
    ),
    parameters={
        "type": "object",
        "properties": {
            "hash": {
                "type": "string",
                "description": "Hash (o prefijo) de la tarjeta. Opcional.",
            }
        },
        "required": [],
    },
    run=_load_card_intel,
)


# ---------------------------------------------------------------------------
# record_attack_result
# ---------------------------------------------------------------------------
def _record_attack_result(ctx: AgentContext, attack_id: str, result: str,
                          notes: str = "", hash: str = "") -> str:
    attack_id = (attack_id or "").upper()
    if intelmod.get_attack(attack_id) is None:
        return (f"Error: ataque desconocido {attack_id!r} "
                f"(usa uno de {', '.join(intelmod.attack_ids())}).")
    if result not in intelmod.RESULTS:
        return f"Error: resultado inválido {result!r} (usa {'|'.join(intelmod.RESULTS)})."

    h = hash
    if not h:
        try:
            h = _profile(ctx).hash
        except ToolError as exc:
            return f"Error: {exc}"

    if ctx.dry_run:
        return (f"(dry-run) se registraría {attack_id} = {result} para la "
                f"tarjeta {h} — nada escrito en la intel DB.")
    if not ctx.allow_write:
        return ("Escritura no permitida (ctx.allow_write=False): no se "
                "registró el outcome. Pide confirmación al operador para "
                "activar allow_write si de verdad quieres guardarlo.")

    project = _require_project(ctx)
    from ..project.inteldb import IntelDB

    with IntelDB(project) as db:
        if db.get_card(h) is None:
            db.upsert_card(_profile(ctx))
        oid = db.add_outcome(h, attack_id, result, notes=notes)
    return f"Registrado: {attack_id} = {result} para {h} (id={oid})."


TOOL_RECORD_ATTACK_RESULT = Tool(
    name="record_attack_result",
    description=(
        "Registra el resultado de probar un ataque (ATTACK-1..11) contra una "
        "tarjeta en la intel DB del proyecto: success | partial | failed | "
        "blocked | error. Respeta dry-run/allow-write: con dry_run no escribe "
        "nada (solo simula); sin allow_write se niega a escribir."
    ),
    parameters={
        "type": "object",
        "properties": {
            "attack_id": {"type": "string", "description": "p.ej. ATTACK-1"},
            "result": {
                "type": "string",
                "enum": list(intelmod.RESULTS),
                "description": "Resultado del intento.",
            },
            "notes": {"type": "string", "description": "Notas libres (opcional)."},
            "hash": {
                "type": "string",
                "description": "Hash de la tarjeta. Opcional: por defecto la captura activa.",
            },
        },
        "required": ["attack_id", "result"],
    },
    run=_record_attack_result,
)


# ---------------------------------------------------------------------------
# list_known_cards
# ---------------------------------------------------------------------------
def _list_known_cards(ctx: AgentContext) -> str:
    project = _require_project(ctx)
    from ..project.inteldb import IntelDB

    with IntelDB(project) as db:
        cards = db.list_cards()
        patterns = db.patterns()

    if not cards:
        return "Sin tarjetas registradas en la intel DB de este proyecto."
    lines = [f"{len(cards)} tarjeta(s) conocida(s):"]
    for c in cards:
        lines.append(
            f"  {c.hash[:16]}…  {c.profile.scheme or '—'} {c.profile.label}  "
            f"vista {c.times_seen}x  notas={c.notes or '—'}"
        )
    if patterns:
        lines.append("Patrones cross-card:")
        lines.extend(f"  {p}" for p in patterns)
    return "\n".join(lines)


TOOL_LIST_KNOWN_CARDS = Tool(
    name="list_known_cards",
    description=(
        "Lista todas las tarjetas de la intel DB del proyecto (hash, "
        "esquema, veces vista, notas) y los patrones cross-card detectados "
        "(mismo resultado repetido en 2+ tarjetas)."
    ),
    parameters={"type": "object", "properties": {}, "required": []},
    run=_list_known_cards,
)


# ---------------------------------------------------------------------------
# list_playbooks / preview_mutations
# ---------------------------------------------------------------------------
def _list_playbooks(ctx: AgentContext) -> str:
    lines = []
    for pb in playbooksmod.playbooks():
        refs = ", ".join(pb["attack_ref"])
        lines.append(f"{pb['id']} — {pb['title']}: {pb['description']} (ataques: {refs})")
    return "\n".join(lines)


TOOL_LIST_PLAYBOOKS = Tool(
    name="list_playbooks",
    description=(
        "Lista los playbooks COMBO-A..E del motor de mutaciones: id, título, "
        "descripción del vector y los ATTACK-x que implementa cada uno."
    ),
    parameters={"type": "object", "properties": {}, "required": []},
    run=_list_playbooks,
)


def _preview_mutations(ctx: AgentContext, playbook_id: str = "",
                       config: dict | None = None) -> str:
    dump = _require_capture(ctx)
    if playbook_id:
        pb = playbooksmod.get_playbook(playbook_id)
        if pb is None:
            return f"Error: playbook desconocido {playbook_id!r}."
        cfg_dict = pb["config"]
    elif config:
        cfg_dict = config
    else:
        return "Error: indica `playbook_id` (p.ej. COMBO-A) o una `config` de mutaciones."
    try:
        cfg = MutationConfig.from_dict(cfg_dict)
    except Exception as exc:  # una config mal formada no debe tumbar el agente
        return f"Error en la configuración de mutaciones: {exc}"
    lines = preview_dump(dump, cfg)
    return "\n".join(lines)


TOOL_PREVIEW_MUTATIONS = Tool(
    name="preview_mutations",
    description=(
        "Vista previa OFFLINE (sin tocar la tarjeta) del diff que producirían "
        "unas mutaciones sobre la captura activa: pasa `playbook_id` (p.ej. "
        "COMBO-B) para usar un playbook curado, o `config` con el dict de "
        "`MutationConfig.from_dict` para una config a medida."
    ),
    parameters={
        "type": "object",
        "properties": {
            "playbook_id": {"type": "string", "description": "p.ej. COMBO-A..E"},
            "config": {
                "type": "object",
                "description": "Config de mutaciones a medida (ver MutationConfig.from_dict).",
            },
        },
        "required": [],
    },
    run=_preview_mutations,
)


# ---------------------------------------------------------------------------
# run_poc
# ---------------------------------------------------------------------------
def _run_poc(ctx: AgentContext, poc_id: str, variables: dict | None = None) -> str:
    project = _require_project(ctx)
    from ..poc import registry as poc_registry
    from ..poc import runner as poc_runner

    poc_registry.load_plugins(project)
    p = poc_registry.get(poc_id)
    if p is None:
        return f"Error: PoC desconocido {poc_id!r} (¿está en <proyecto>/pocs/?)."

    merged_vars = _project_variables(project)
    if variables:
        merged_vars.update({str(k): str(v) for k, v in variables.items()})

    run_dir = poc_runner.run_dir_for(project, poc_id)
    pctx = poc_runner.make_context(
        project, card=ctx.card, variables=merged_vars,
        dry_run=ctx.dry_run, allow_write=ctx.allow_write, run_dir=run_dir,
    )
    result = poc_runner.run_poc(p, pctx)
    poc_runner.save_result(pctx, p.meta, result)

    lines = [f"PoC {poc_id}: {result.status} — {result.summary}"]
    for f in result.findings:
        lines.append(f"  [{f.severity}] {f.title}: {f.detail}")
    lines.append(f"Evidencia en: {run_dir}")
    return "\n".join(lines)


TOOL_RUN_POC = Tool(
    name="run_poc",
    description=(
        "Ejecuta un PoC (`@poc`) ya cargado en `<proyecto>/pocs/*.py` contra "
        "la tarjeta/variables del contexto y guarda su resultado+evidencia en "
        "`<proyecto>/poc_runs/`. Respeta dry-run/allow-write del contexto "
        "(el propio framework de PoCs ya bloquea HTTP de escritura sin ellos)."
    ),
    parameters={
        "type": "object",
        "properties": {
            "poc_id": {"type": "string", "description": "Id del PoC registrado."},
            "variables": {
                "type": "object",
                "description": "Overrides de variables del proyecto para este run (opcional).",
            },
        },
        "required": ["poc_id"],
    },
    run=_run_poc,
)


# ---------------------------------------------------------------------------
# list_session_logs / read_session_log
# ---------------------------------------------------------------------------
def _list_session_logs(ctx: AgentContext) -> str:
    project = _require_project(ctx)
    from ..session import recorder

    paths = recorder.list_sessions(project)
    if not paths:
        return "Sin sesiones grabadas en este proyecto."
    return "\n".join(p.stem for p in paths)


TOOL_LIST_SESSION_LOGS = Tool(
    name="list_session_logs",
    description=(
        "Lista los ids de sesión EMV grabadas en `<proyecto>/sessions/` "
        "(con `emvy -R` o desde la UI), más reciente primero."
    ),
    parameters={"type": "object", "properties": {}, "required": []},
    run=_list_session_logs,
)


def _read_session_log(ctx: AgentContext, sid: str) -> str:
    project = _require_project(ctx)
    from ..core.apduprint import format_exchange
    from ..session import recorder

    paths = recorder.list_sessions(project)
    match = next((p for p in paths if p.stem == sid or p.stem.startswith(sid)), None)
    if match is None:
        return f"Error: no se encontró la sesión {sid!r}."
    session = recorder.load_session(match)
    lines = [
        f"Sesión {session.sid}  started={session.started}  "
        f"closed={session.closed or '(abierta)'}  reader={session.reader or '—'}"
    ]
    for ex in session.exchanges:
        lines.append(format_exchange(ex))
    return "\n".join(lines)


TOOL_READ_SESSION_LOG = Tool(
    name="read_session_log",
    description=(
        "Lee una sesión grabada (por id o prefijo) y la imprime con el APDU "
        "printer (comando + respuesta + status word, CLA-aware)."
    ),
    parameters={
        "type": "object",
        "properties": {
            "sid": {"type": "string", "description": "Id (o prefijo) de la sesión."}
        },
        "required": ["sid"],
    },
    run=_read_session_log,
)


# ---------------------------------------------------------------------------
# Registro / tool_specs / dispatch
# ---------------------------------------------------------------------------
_ALL_TOOLS: tuple[Tool, ...] = (
    TOOL_FINGERPRINT_CARD,
    TOOL_RECOMMEND_ATTACKS,
    TOOL_LOAD_CARD_INTEL,
    TOOL_RECORD_ATTACK_RESULT,
    TOOL_LIST_KNOWN_CARDS,
    TOOL_LIST_PLAYBOOKS,
    TOOL_PREVIEW_MUTATIONS,
    TOOL_RUN_POC,
    TOOL_LIST_SESSION_LOGS,
    TOOL_READ_SESSION_LOG,
)


def build_registry() -> dict[str, Tool]:
    """Registro por defecto: todas las tools declaradas en este módulo."""
    return {t.name: t for t in _ALL_TOOLS}


def tool_specs(registry: dict[str, Tool]) -> list[dict]:
    """Convierte el registro al formato de tools estilo OpenAI que espera
    `LLMProvider.chat(system, messages, tools)`."""
    return [
        {
            "type": "function",
            "function": {
                "name": t.name,
                "description": t.description,
                "parameters": t.parameters,
            },
        }
        for t in registry.values()
    ]


def dispatch(registry: dict[str, Tool], ctx: AgentContext, call: "ToolCall") -> str:
    """Ejecuta una `ToolCall` contra el registro. Nunca lanza: una tool
    desconocida o que falla devuelve un string de error legible por el
    modelo, para que el bucle del agente pueda seguir."""
    tool = registry.get(call.name)
    if tool is None:
        return f"Error: tool desconocida {call.name!r} (disponibles: {', '.join(sorted(registry))})."
    args = call.arguments or {}
    if not isinstance(args, dict):
        return f"Error: argumentos inválidos para {call.name!r} (se esperaba un objeto JSON)."
    try:
        return tool.run(ctx, **args)
    except ToolError as exc:
        return f"Error: {exc}"
    except TypeError as exc:
        return f"Error: argumentos inválidos para {call.name!r}: {exc}"
    except Exception as exc:  # noqa: BLE001 — una tool rota no tumba el bucle del agente
        return f"Error ejecutando {call.name!r}: {type(exc).__name__}: {exc}"
