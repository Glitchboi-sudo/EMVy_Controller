"""Tests de la capa de proveedor LLM (`emvy.agent.provider`): offline, sin red,
sin SDKs instalados. `LocalProvider` se prueba monkeypatcheando
`urllib.request.urlopen`; `resolve_provider` se prueba monkeypatcheando
`os.environ`; la carga perezosa de `anthropic`/`openai` se prueba forzando un
`ImportError` vía `sys.modules`.
"""
from __future__ import annotations

import io
import json
import sys
import types
import urllib.error

import pytest

from emvy.agent import provider as prov


def _install_fake_sdk(monkeypatch, module_name: str, client_attr: str, error_attr: str) -> None:
    """Instala un módulo falso mínimo en `sys.modules` para simular que el SDK
    (`anthropic`/`openai`) SÍ está instalado, sin depender de que lo esté de
    verdad en este entorno — solo para probar el *dispatch* de
    `resolve_provider`/el constructor, nunca llamadas de red reales."""
    fake = types.ModuleType(module_name)

    class _FakeClient:
        def __init__(self, *args, **kwargs):
            pass

    class _FakeError(Exception):
        pass

    setattr(fake, client_attr, _FakeClient)
    setattr(fake, error_attr, _FakeError)
    monkeypatch.setitem(sys.modules, module_name, fake)


# ---------------------------------------------------------------------------
# Importar el módulo no debe requerir anthropic ni openai (imports perezosos)
# ---------------------------------------------------------------------------

def test_import_does_not_require_sdks():
    # Si llegamos aquí, el import de arriba (nivel de módulo) ya tuvo éxito.
    assert hasattr(prov, "LocalProvider")
    assert hasattr(prov, "AnthropicProvider")
    assert hasattr(prov, "OpenAIProvider")
    assert hasattr(prov, "resolve_provider")


def _force_import_error(monkeypatch, module_name: str) -> None:
    """Hace que `import <module_name>` falle con ImportError, esté o no
    instalado de verdad en este entorno (truco estándar: `None` en
    `sys.modules` hace que el import falle)."""
    monkeypatch.setitem(sys.modules, module_name, None)


def test_anthropic_provider_without_sdk_raises_clear_error(monkeypatch):
    _force_import_error(monkeypatch, "anthropic")
    with pytest.raises(prov.AgentError, match="anthropic"):
        prov.AnthropicProvider()


def test_openai_provider_without_sdk_raises_clear_error(monkeypatch):
    _force_import_error(monkeypatch, "openai")
    with pytest.raises(prov.AgentError, match="openai"):
        prov.OpenAIProvider()


# ---------------------------------------------------------------------------
# LocalProvider.chat — stdlib puro, urlopen monkeypatcheado
# ---------------------------------------------------------------------------

class _FakeHTTPResponse:
    def __init__(self, body: bytes) -> None:
        self._body = body

    def read(self) -> bytes:
        return self._body

    def __enter__(self) -> "_FakeHTTPResponse":
        return self

    def __exit__(self, *exc) -> None:
        return None


def test_local_provider_parses_tool_calls(monkeypatch):
    canned = {
        "choices": [
            {
                "message": {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [
                        {
                            "id": "call_1",
                            "type": "function",
                            "function": {
                                "name": "fingerprint_card",
                                "arguments": json.dumps({"project": "lab"}),
                            },
                        }
                    ],
                }
            }
        ]
    }

    captured_requests = []

    def fake_urlopen(request, timeout=None):
        captured_requests.append(request)
        return _FakeHTTPResponse(json.dumps(canned).encode("utf-8"))

    monkeypatch.setattr(prov.urllib.request, "urlopen", fake_urlopen)

    client = prov.LocalProvider(model="llama3.1", base_url="http://localhost:11434/v1")
    turn = client.chat(
        system="eres un agente EMVy",
        messages=[{"role": "user", "content": "huella de la tarjeta"}],
        tools=[{"type": "function", "function": {"name": "fingerprint_card", "parameters": {}}}],
    )

    assert turn.text is None
    assert len(turn.tool_calls) == 1
    call = turn.tool_calls[0]
    assert isinstance(call, prov.ToolCall)
    assert call.id == "call_1"
    assert call.name == "fingerprint_card"
    assert call.arguments == {"project": "lab"}

    # La URL y el payload reflejan el contrato esperado.
    assert len(captured_requests) == 1
    req = captured_requests[0]
    assert req.full_url == "http://localhost:11434/v1/chat/completions"
    sent = json.loads(req.data)
    assert sent["model"] == "llama3.1"
    assert sent["messages"][0] == {"role": "system", "content": "eres un agente EMVy"}
    assert sent["tools"][0]["function"]["name"] == "fingerprint_card"


def test_local_provider_parses_plain_text(monkeypatch):
    canned = {
        "choices": [
            {"message": {"role": "assistant", "content": "Hola, no necesito herramientas."}}
        ]
    }

    def fake_urlopen(request, timeout=None):
        return _FakeHTTPResponse(json.dumps(canned).encode("utf-8"))

    monkeypatch.setattr(prov.urllib.request, "urlopen", fake_urlopen)

    client = prov.LocalProvider(base_url="http://localhost:11434/v1")
    turn = client.chat(system="s", messages=[{"role": "user", "content": "hola"}], tools=[])

    assert turn.text == "Hola, no necesito herramientas."
    assert turn.tool_calls == ()


def test_local_provider_http_error_raises_agent_error(monkeypatch):
    def fake_urlopen(request, timeout=None):
        raise urllib.error.HTTPError(
            url="http://localhost:11434/v1/chat/completions",
            code=400,
            msg="Bad Request",
            hdrs=None,
            fp=io.BytesIO(b'{"error": "model does not support tools"}'),
        )

    monkeypatch.setattr(prov.urllib.request, "urlopen", fake_urlopen)

    client = prov.LocalProvider(model="tinyllama", base_url="http://localhost:11434/v1")
    with pytest.raises(prov.AgentError, match="tool-calling"):
        client.chat(system="s", messages=[], tools=[{"type": "function", "function": {"name": "x"}}])


def test_local_provider_connection_error_raises_agent_error(monkeypatch):
    def fake_urlopen(request, timeout=None):
        raise urllib.error.URLError("connection refused")

    monkeypatch.setattr(prov.urllib.request, "urlopen", fake_urlopen)

    client = prov.LocalProvider(base_url="http://localhost:11434/v1")
    with pytest.raises(prov.AgentError):
        client.chat(system="s", messages=[], tools=[])


def test_list_models(monkeypatch):
    canned = {"data": [{"id": "llama3.1"}, {"id": "qwen2.5-coder"}]}

    def fake_urlopen(request, timeout=None):
        return _FakeHTTPResponse(json.dumps(canned).encode("utf-8"))

    monkeypatch.setattr(prov.urllib.request, "urlopen", fake_urlopen)

    models = prov.list_models(base_url="http://localhost:11434/v1")
    assert models == ["llama3.1", "qwen2.5-coder"]


# ---------------------------------------------------------------------------
# resolve_provider — orden de detección
# ---------------------------------------------------------------------------

def _clear_llm_env(monkeypatch):
    for key in ("EMVY_LLM_PROVIDER", "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "EMVY_LLM_BASE_URL"):
        monkeypatch.delenv(key, raising=False)


def test_resolve_provider_explicit_arg_wins(monkeypatch):
    _clear_llm_env(monkeypatch)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-whatever")
    # Aunque ANTHROPIC_API_KEY esté presente, el argumento explícito manda.
    resolved = prov.resolve_provider(provider="local", base_url="http://localhost:11434/v1")
    assert isinstance(resolved, prov.LocalProvider)


def test_resolve_provider_env_var_provider(monkeypatch):
    _clear_llm_env(monkeypatch)
    monkeypatch.setenv("EMVY_LLM_PROVIDER", "local")
    monkeypatch.setenv("EMVY_LLM_BASE_URL", "http://localhost:11434/v1")
    resolved = prov.resolve_provider()
    assert isinstance(resolved, prov.LocalProvider)
    assert resolved.base_url == "http://localhost:11434/v1"


def test_resolve_provider_detects_anthropic_api_key(monkeypatch):
    _clear_llm_env(monkeypatch)
    _install_fake_sdk(monkeypatch, "anthropic", "Anthropic", "APIError")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-whatever")
    resolved = prov.resolve_provider()
    assert isinstance(resolved, prov.AnthropicProvider)
    assert resolved.name == "anthropic"


def test_resolve_provider_detects_openai_api_key(monkeypatch):
    _clear_llm_env(monkeypatch)
    _install_fake_sdk(monkeypatch, "openai", "OpenAI", "OpenAIError")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-whatever")
    resolved = prov.resolve_provider()
    assert isinstance(resolved, prov.OpenAIProvider)
    assert resolved.name == "openai"


def test_resolve_provider_anthropic_beats_openai(monkeypatch):
    _clear_llm_env(monkeypatch)
    _install_fake_sdk(monkeypatch, "anthropic", "Anthropic", "APIError")
    _install_fake_sdk(monkeypatch, "openai", "OpenAI", "OpenAIError")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-whatever")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-whatever")
    resolved = prov.resolve_provider()
    assert isinstance(resolved, prov.AnthropicProvider)


def test_resolve_provider_falls_back_to_local_base_url(monkeypatch):
    _clear_llm_env(monkeypatch)
    monkeypatch.setenv("EMVY_LLM_BASE_URL", "http://localhost:1234/v1")
    resolved = prov.resolve_provider()
    assert isinstance(resolved, prov.LocalProvider)
    assert resolved.base_url == "http://localhost:1234/v1"


def test_resolve_provider_raises_when_nothing_configured(monkeypatch):
    _clear_llm_env(monkeypatch)
    with pytest.raises(prov.AgentError, match="ANTHROPIC_API_KEY"):
        prov.resolve_provider()


def test_resolve_provider_unknown_provider_string(monkeypatch):
    _clear_llm_env(monkeypatch)
    with pytest.raises(prov.AgentError, match="desconocido"):
        prov.resolve_provider(provider="not-a-real-provider")
