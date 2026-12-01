"""Tests offline del agente LLM (tools + orquestador), sin red ni API key.

`emvy.agent.tools`/`emvy.agent.agent` importan tipos de `emvy.agent.provider`
(el contrato `LLMProvider`/`AssistantTurn`/`ToolCall`/`AgentError`, que
implementa un agente hermano). Si ese módulo aún no existe en este checkout,
instalamos aquí un shim mínimo en `sys.modules` ANTES de importar `tools`/
`agent` — así la suite corre sola sin tocar `emvy/agent/provider.py` ni
depender de que ya esté escrito. El `ScriptedProvider` de más abajo es
nuestro, no el real: nunca importamos un provider de verdad en los tests.
"""
import sys
import types
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

try:
    import emvy.agent.provider  # noqa: F401
except ImportError:
    _shim = types.ModuleType("emvy.agent.provider")

    @dataclass(frozen=True)
    class _ToolCall:
        id: str
        name: str
        arguments: dict

    @dataclass(frozen=True)
    class _AssistantTurn:
        text: str | None
        tool_calls: tuple = ()

    class _AgentError(RuntimeError):
        pass

    class _LLMProvider:  # Protocol de verdad en el real; aquí basta un marcador
        name: str
        model: str

        def chat(self, system, messages, tools):  # pragma: no cover - contrato
            raise NotImplementedError

    _shim.ToolCall = _ToolCall
    _shim.AssistantTurn = _AssistantTurn
    _shim.AgentError = _AgentError
    _shim.LLMProvider = _LLMProvider
    sys.modules["emvy.agent.provider"] = _shim

import pytest  # noqa: E402

from fakecard import build_fake_card  # noqa: E402

from emvy.agent import tools as agent_tools  # noqa: E402
from emvy.agent.agent import build_system_prompt, run_agent  # noqa: E402
from emvy.agent.provider import AssistantTurn, ToolCall  # noqa: E402
from emvy.agent.tools import AgentContext, ToolError, dispatch  # noqa: E402
from emvy.poc import registry as poc_registry  # noqa: E402
from emvy.project import store  # noqa: E402
from emvy.session.capture import capture_card  # noqa: E402


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------
@pytest.fixture
def xdg(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    return tmp_path


@pytest.fixture
def project(xdg):
    return store.create_project("lab")


@pytest.fixture
def capture():
    send, _ = build_fake_card()
    return capture_card(send, profile={})


@pytest.fixture
def ctx(project, capture):
    return AgentContext(project=project, capture=capture, dry_run=True, allow_write=False)


POC_PLUGIN = '''
from emvy.poc import poc, Severity, Status

@poc(id="demo-agent", title="Demo agente", category="emv", severity=Severity.LOW,
     authorization="lab")
def run(ctx):
    return ctx.result(Status.INFO, "ok")
'''


# ---------------------------------------------------------------------------
# System prompt
# ---------------------------------------------------------------------------
def test_build_system_prompt_menciona_catalogo_y_combo():
    prompt = build_system_prompt()
    assert "ATTACK-1" in prompt
    assert "COMBO-A" in prompt or "COMBO-B" in prompt
    assert "fingerprint_card" in prompt  # menciona el flujo de tools


# ---------------------------------------------------------------------------
# Registro de tools / dispatch
# ---------------------------------------------------------------------------
def test_tool_specs_formato_openai():
    registry = agent_tools.build_registry()
    specs = agent_tools.tool_specs(registry)
    assert specs
    for spec in specs:
        assert spec["type"] == "function"
        fn = spec["function"]
        assert fn["name"] in registry
        assert isinstance(fn["parameters"], dict)


def test_fingerprint_card(ctx):
    registry = agent_tools.build_registry()
    out = dispatch(registry, ctx, ToolCall(id="1", name="fingerprint_card", arguments={}))
    assert out and "Hash" in out
    assert "Error" not in out


def test_recommend_attacks(ctx):
    registry = agent_tools.build_registry()
    out = dispatch(registry, ctx, ToolCall(id="1", name="recommend_attacks", arguments={}))
    assert out
    assert "ATTACK-" in out


def test_load_card_intel_sin_registro(ctx):
    registry = agent_tools.build_registry()
    out = dispatch(registry, ctx, ToolCall(id="1", name="load_card_intel", arguments={}))
    assert out  # "Sin registro..." es una respuesta válida, no un crash


def test_record_attack_result_dry_run(ctx):
    registry = agent_tools.build_registry()
    out = dispatch(registry, ctx, ToolCall(
        id="1", name="record_attack_result",
        arguments={"attack_id": "ATTACK-1", "result": "partial"}))
    assert "dry-run" in out
    # nada se escribió: la intel DB sigue sin outcomes
    with_db = agent_tools._profile(ctx)
    from emvy.project.inteldb import IntelDB
    with IntelDB(ctx.project) as db:
        row = db.get_card(with_db.hash)
    assert row is None


def test_record_attack_result_requiere_allow_write(project, capture):
    ctx2 = AgentContext(project=project, capture=capture, dry_run=False, allow_write=False)
    registry = agent_tools.build_registry()
    out = dispatch(registry, ctx2, ToolCall(
        id="1", name="record_attack_result",
        arguments={"attack_id": "ATTACK-1", "result": "success"}))
    assert "no permitida" in out.lower() or "allow_write" in out


def test_record_attack_result_escribe_con_allow_write(project, capture):
    ctx2 = AgentContext(project=project, capture=capture, dry_run=False, allow_write=True)
    registry = agent_tools.build_registry()
    out = dispatch(registry, ctx2, ToolCall(
        id="1", name="record_attack_result",
        arguments={"attack_id": "ATTACK-1", "result": "success"}))
    assert "Registrado" in out
    from emvy.project.inteldb import IntelDB
    profile = agent_tools._profile(ctx2)
    with IntelDB(project) as db:
        outcomes = db.outcomes_for(profile.hash)
    assert len(outcomes) == 1 and outcomes[0].result == "success"


def test_record_attack_result_ataque_desconocido(ctx):
    registry = agent_tools.build_registry()
    out = dispatch(registry, ctx, ToolCall(
        id="1", name="record_attack_result",
        arguments={"attack_id": "ATTACK-99", "result": "success"}))
    assert "desconocido" in out.lower()


def test_list_known_cards(ctx):
    registry = agent_tools.build_registry()
    out = dispatch(registry, ctx, ToolCall(id="1", name="list_known_cards", arguments={}))
    assert out


def test_list_playbooks(ctx):
    registry = agent_tools.build_registry()
    out = dispatch(registry, ctx, ToolCall(id="1", name="list_playbooks", arguments={}))
    assert "COMBO-A" in out


def test_preview_mutations_playbook(ctx):
    registry = agent_tools.build_registry()
    out = dispatch(registry, ctx, ToolCall(
        id="1", name="preview_mutations", arguments={"playbook_id": "COMBO-B"}))
    assert out


def test_preview_mutations_playbook_desconocido(ctx):
    registry = agent_tools.build_registry()
    out = dispatch(registry, ctx, ToolCall(
        id="1", name="preview_mutations", arguments={"playbook_id": "COMBO-ZZZ"}))
    assert "desconocido" in out.lower()


def test_run_poc(project, capture):
    poc_registry.clear()
    (project.pocs_dir / "demo_agent.py").write_text(POC_PLUGIN)
    ctx2 = AgentContext(project=project, capture=capture, dry_run=True, allow_write=False)
    registry = agent_tools.build_registry()
    out = dispatch(registry, ctx2, ToolCall(
        id="1", name="run_poc", arguments={"poc_id": "demo-agent"}))
    assert "demo-agent" in out
    assert "Error" not in out


def test_run_poc_desconocido(ctx):
    poc_registry.clear()
    registry = agent_tools.build_registry()
    out = dispatch(registry, ctx, ToolCall(
        id="1", name="run_poc", arguments={"poc_id": "no-existe"}))
    assert "Error" in out


def test_list_session_logs_vacio(ctx):
    registry = agent_tools.build_registry()
    out = dispatch(registry, ctx, ToolCall(id="1", name="list_session_logs", arguments={}))
    assert out


def test_read_session_log_no_encontrada(ctx):
    registry = agent_tools.build_registry()
    out = dispatch(registry, ctx, ToolCall(
        id="1", name="read_session_log", arguments={"sid": "noexiste"}))
    assert "Error" in out


def test_dispatch_tool_desconocida(ctx):
    registry = agent_tools.build_registry()
    out = dispatch(registry, ctx, ToolCall(id="1", name="no_tal_tool", arguments={}))
    assert "desconocida" in out.lower()


def test_dispatch_tool_que_lanza_no_tumba(ctx):
    """Una tool que necesita proyecto pero se le da un contexto sin él no debe
    propagar la excepción: dispatch la convierte en texto de error."""
    sin_proyecto = AgentContext(project=None, capture=None)
    registry = agent_tools.build_registry()
    out = dispatch(registry, sin_proyecto, ToolCall(
        id="1", name="load_card_intel", arguments={}))
    assert isinstance(out, str) and "Error" in out


def test_dispatch_argumentos_invalidos_no_tumba(ctx):
    registry = agent_tools.build_registry()
    out = dispatch(registry, ctx, ToolCall(
        id="1", name="record_attack_result", arguments={"attack_id_mal": "x"}))
    assert isinstance(out, str) and "Error" in out


# ---------------------------------------------------------------------------
# Orquestador: run_agent
# ---------------------------------------------------------------------------
class ScriptedProvider:
    """Provider falso: devuelve los turnos indicados, uno por llamada a chat()."""

    name = "scripted"
    model = "scripted-1"

    def __init__(self, turns):
        self._turns = list(turns)
        self.calls = 0
        self.seen_messages: list[list[dict]] = []

    def chat(self, system, messages, tools):
        self.calls += 1
        self.seen_messages.append(list(messages))
        if self._turns:
            return self._turns.pop(0)
        return AssistantTurn(text="(sin más turnos programados)", tool_calls=())


class AlwaysToolProvider:
    """Provider falso que SIEMPRE pide una tool call (para probar max_steps)."""

    name = "always-tool"
    model = "m"

    def __init__(self):
        self.calls = 0

    def chat(self, system, messages, tools):
        self.calls += 1
        return AssistantTurn(
            text=None,
            tool_calls=(ToolCall(id=f"c{self.calls}", name="list_playbooks", arguments={}),),
        )


def test_run_agent_ejecuta_tool_y_termina(ctx):
    provider = ScriptedProvider([
        AssistantTurn(text=None, tool_calls=(
            ToolCall(id="c1", name="fingerprint_card", arguments={}),
        )),
        AssistantTurn(text="Tarjeta perfilada: todo listo.", tool_calls=()),
    ])
    events = []
    outputs = []
    messages = run_agent(
        provider, ctx, task="Perfila la tarjeta activa.",
        interactive=False, max_steps=10,
        on_event=events.append, output_fn=outputs.append,
    )
    assert provider.calls == 2  # un tool-call turn + un turno final de texto

    tool_msgs = [m for m in messages if m.get("role") == "tool"]
    assert tool_msgs and "Hash" in tool_msgs[0]["content"]

    assistant_texts = [m for m in messages if m.get("role") == "assistant" and m.get("content")]
    assert any("todo listo" in m["content"] for m in assistant_texts)

    assert any(e["type"] == "tool_call" and e["name"] == "fingerprint_card" for e in events)
    assert any(e["type"] == "assistant" for e in events)


def test_run_agent_no_interactivo_para_en_primer_texto(ctx):
    provider = ScriptedProvider([AssistantTurn(text="listo", tool_calls=())])
    messages = run_agent(provider, ctx, task="hola", interactive=False)
    assert provider.calls == 1
    assert messages[-1] == {"role": "assistant", "content": "listo"}


def test_run_agent_max_steps_limita_el_bucle(ctx):
    provider = AlwaysToolProvider()
    run_agent(provider, ctx, task="nunca termines", interactive=False, max_steps=3)
    assert provider.calls == 3


def test_run_agent_interactivo_sin_task_pide_input_y_para_en_salir(ctx):
    provider = ScriptedProvider([AssistantTurn(text="¿en qué ayudo?", tool_calls=())])
    inputs = iter(["hola agente", "salir"])
    messages = run_agent(
        provider, ctx, task=None, interactive=True,
        input_fn=lambda _p: next(inputs), output_fn=lambda _s: None,
    )
    assert messages[0] == {"role": "user", "content": "hola agente"}
    assert provider.calls == 1  # tras el texto final pidió el siguiente turno y vio "salir"


def test_run_agent_interactivo_vacio_sin_task_no_llama_al_provider(ctx):
    provider = ScriptedProvider([AssistantTurn(text="no debería verse", tool_calls=())])
    messages = run_agent(
        provider, ctx, task=None, interactive=True,
        input_fn=lambda _p: "", output_fn=lambda _s: None,
    )
    assert messages == []
    assert provider.calls == 0
