"""Orquestador del agente LLM: construye el system prompt (catálogo ATTACK-1..11
+ playbooks COMBO) y corre el bucle plan→tool-call→observación→reconsulta sobre
un `LLMProvider` provider-agnostic (ver `emvy.agent.provider`).

Todo el motor que el agente orquesta (fingerprint, intel DB, mutaciones, PoCs,
logs de sesión) ya existe en EMVy; este módulo es solo el pegamento: nada de
lógica EMV aquí. El bucle es **provider-agnostic** y **offline-testeable**: un
`LLMProvider` falso (`ScriptedProvider` en los tests) basta para probarlo sin
red ni API key.
"""
from __future__ import annotations

import json
from typing import Callable

from ..core import intel as intelmod
from ..core import playbooks as playbooksmod
from . import tools
from .provider import AgentError, AssistantTurn, LLMProvider, ToolCall
from .tools import AgentContext

InputFn = Callable[[str], str]
OutputFn = Callable[[str], None]
OnEvent = Callable[[dict], None] | None

_STOP_WORDS = {"", "salir", "exit", "quit", "q"}


# ---------------------------------------------------------------------------
# System prompt: instrucciones + catálogo ATTACK-1..11 + playbooks COMBO
# ---------------------------------------------------------------------------
def build_system_prompt() -> str:
    """Instrucciones del agente más el catálogo de ataques y playbooks
    embebido (traducción funcional del system prompt de atrium, pero sobre
    las tools de EMVy)."""
    lines = [
        "Eres el agente de pruebas de seguridad EMV de EMVy Controller.",
        "Trabajas SOLO sobre tarjetas propias o de laboratorio, en un engagement",
        "ya autorizado; nunca inventes datos de tarjeta ni asumas autorización.",
        "",
        "Flujo recomendado en cada tarjeta nueva:",
        "  1. `fingerprint_card` — calcula el hash estable y lo registra en la intel DB.",
        "  2. `load_card_intel` / `recommend_attacks` — consulta qué se sabe ya de ella",
        "     y qué ataques casan con su perfil (PDOL/AIP/CVM/AFL/CDOL/service code).",
        "  3. Elige UN ataque o playbook COMBO cuyas condiciones de disparo casen.",
        "  4. Para probarlo offline usa `preview_mutations` (playbook o config a medida)",
        "     sobre la captura activa, o `run_poc` si hay un PoC del proyecto que lo",
        "     automatice contra un switch/host real.",
        "  5. Registra el resultado con `record_attack_result` (success/partial/failed/",
        "     blocked/error) — esto es una escritura: respeta dry-run/allow-write.",
        "  6. Reconsulta `recommend_attacks`: los resultados parciales y los",
        "     prerrequisitos de COMBO cumplidos reordenan las siguientes sugerencias.",
        "",
        "No hay nada que orquestar sin datos: si no hay captura activa, pide al",
        "operador que capture una tarjeta antes de fingerprint_card/preview_mutations.",
        "",
        "Catálogo de ataques conocidos (ATTACK-1..11):",
    ]
    for a in intelmod.KNOWN_ATTACKS:
        combo = f" — combo {a['combo']}" if a.get("combo") else ""
        relay = " [requiere relay NFC, aún no integrado en EMVy]" if a.get("requires_relay") else ""
        lines.append(f"  * {a['id']} — {a['title']}{combo}{relay}")
        lines.append(f"    {a['description']}")

    lines.append("")
    lines.append("Playbooks COMBO (combinaciones curadas de mutaciones, `core.playbooks`):")
    for pb in playbooksmod.playbooks():
        refs = ", ".join(pb["attack_ref"])
        lines.append(f"  * {pb['id']} — {pb['title']} (implementa {refs})")
        lines.append(f"    {pb['description']}")

    lines.append("")
    lines.append(
        "Usa las tools disponibles para todo esto; no inventes resultados ni "
        "digas que ejecutaste algo que no llamaste como tool."
    )
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Bucle del agente
# ---------------------------------------------------------------------------
def _tool_call_message(turn: AssistantTurn) -> dict:
    return {
        "role": "assistant",
        "content": turn.text,
        "tool_calls": [
            {
                "id": c.id,
                "type": "function",
                "function": {
                    "name": c.name,
                    "arguments": json.dumps(c.arguments or {}, ensure_ascii=False),
                },
            }
            for c in turn.tool_calls
        ],
    }


def run_agent(
    provider: LLMProvider,
    ctx: AgentContext,
    *,
    task: str | None = None,
    interactive: bool = True,
    max_steps: int = 40,
    on_event: OnEvent = None,
    input_fn: InputFn = input,
    output_fn: OutputFn = print,
) -> list[dict]:
    """Bucle plan→tool-call→observación: construye el system prompt, siembra
    `messages` con la primera tarea (o la pide por `input_fn` si es
    interactivo y no hay `task`), y va llamando a `provider.chat(...)` hasta
    que produce texto sin tool calls (fin de turno) o se agota `max_steps`.

    En modo **no interactivo** el bucle para en el primer turno de texto sin
    tool calls. En modo **interactivo** sigue pidiendo el siguiente turno de
    usuario con `input_fn` (para en vacío o "salir"). `input_fn`/`output_fn`
    son inyectables para poder probar el bucle sin terminal real.

    Devuelve la transcripción completa (`messages`, estilo OpenAI) para que
    el caller pueda inspeccionarla o persistirla.
    """
    registry = tools.build_registry()
    specs = tools.tool_specs(registry)
    system = build_system_prompt()
    messages: list[dict] = []

    def emit(event: dict) -> None:
        if on_event:
            on_event(event)

    if task:
        messages.append({"role": "user", "content": task})
    elif interactive:
        first = input_fn("> ")
        if (first or "").strip().lower() in _STOP_WORDS:
            return messages
        messages.append({"role": "user", "content": first})
    else:
        return messages

    steps = 0
    while steps < max_steps:
        steps += 1
        try:
            turn = provider.chat(system, messages, specs)
        except AgentError as exc:
            msg = f"Error del proveedor LLM ({provider.name}): {exc}"
            output_fn(msg)
            emit({"type": "error", "text": msg})
            break
        except Exception as exc:  # noqa: BLE001 — un provider roto no debe tumbar el bucle
            msg = f"Error inesperado del proveedor LLM ({provider.name}): {exc}"
            output_fn(msg)
            emit({"type": "error", "text": msg})
            break

        if turn.tool_calls:
            messages.append(_tool_call_message(turn))
            for call in turn.tool_calls:
                result = tools.dispatch(registry, ctx, call)
                emit({"type": "tool_call", "name": call.name,
                      "arguments": call.arguments, "result": result})
                output_fn(f"[{call.name}] {result}")
                messages.append({"role": "tool", "tool_call_id": call.id, "content": result})
            continue  # el modelo necesita ver las observaciones antes de seguir

        if turn.text:
            messages.append({"role": "assistant", "content": turn.text})
            output_fn(turn.text)
            emit({"type": "assistant", "text": turn.text})

        if not interactive:
            break

        nxt = input_fn("> ")
        if (nxt or "").strip().lower() in _STOP_WORDS:
            break
        messages.append({"role": "user", "content": nxt})

    return messages
