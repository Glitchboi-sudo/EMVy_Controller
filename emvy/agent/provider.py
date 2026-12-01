"""Capa de proveedor LLM **agnóstica** con tool-calling, opcional y offline-friendly.

Tres backends, mismo contrato (`LLMProvider.chat`):

- `LocalProvider` — **solo stdlib** (`urllib.request`): habla con cualquier servidor
  OpenAI-compatible (Ollama, LM Studio, vLLM, llama.cpp, OpenRouter, Groq…). No
  requiere ningún SDK instalado ni API key.
- `AnthropicProvider` — importa `anthropic` de forma perezosa (solo al construirse);
  si no está instalado, lanza `AgentError` con instrucciones de instalación.
- `OpenAIProvider` — igual, pero con `openai`.

`messages` (el historial) y `tools` (catálogo) usan **forma estilo OpenAI** en
todo el contrato — ver docstrings de `LLMProvider.chat`; cada proveedor traduce
hacia/desde su propia API y devuelve siempre un `AssistantTurn` normalizado.

Todo el paquete `emvy.agent` es opcional: `import emvy.agent.provider` debe
funcionar sin `anthropic` ni `openai` instalados (los imports son perezosos,
dentro de `__init__`). Nunca se registran API keys en logs.
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Protocol


class AgentError(RuntimeError):
    """Error de la capa de agente: proveedor no configurado, SDK ausente, modelo
    sin tool-calling, fallo de red/API, respuesta con forma inesperada, etc."""


@dataclass(frozen=True)
class ToolCall(object):
    """Una llamada a herramienta solicitada por el modelo (argumentos ya
    parseados de JSON a `dict`, nunca el string crudo)."""
    id: str
    name: str
    arguments: dict


@dataclass(frozen=True)
class AssistantTurn(object):
    """Un turno del asistente: texto (puede ser `None` si solo hay tool calls) y
    las llamadas a herramienta solicitadas (tupla vacía si el modelo terminó)."""
    text: str | None
    tool_calls: tuple[ToolCall, ...]


class LLMProvider(Protocol):
    """Contrato que implementa cada backend. `chat` recibe y devuelve datos en
    forma **estilo OpenAI**:

    - `messages`: lista de turnos previos —
      `{"role": "user", "content": str}`,
      `{"role": "assistant", "content": str | None, "tool_calls": [...]}` (cada
      `tool_calls[i]` es `{"id", "type": "function", "function": {"name",
      "arguments": <json_str>}}`),
      `{"role": "tool", "tool_call_id": str, "content": str}`.
    - `tools`: catálogo de funciones —
      `[{"type": "function", "function": {"name", "description",
      "parameters": <JSON Schema>}}]`.

    Cada proveedor traduce este contrato a su propia API (Anthropic Messages API,
    OpenAI Chat Completions, o el servidor local OpenAI-compatible) y devuelve un
    `AssistantTurn` normalizado.
    """
    name: str
    model: str

    def chat(self, system: str, messages: list[dict], tools: list[dict]) -> AssistantTurn: ...


# Modelos por defecto, razonables para tool-calling a buen costo/latencia.
DEFAULT_MODELS: dict[str, str] = {
    "anthropic": "claude-sonnet-5",
    "openai": "gpt-4o",
    "local": "llama3.1",
}

# Ollama expone un endpoint OpenAI-compatible en este prefijo por defecto.
DEFAULT_LOCAL_BASE_URL = "http://localhost:11434/v1"


# --------------------------------------------------------------------------
# Helpers puros (parseo de respuestas estilo OpenAI — compartido por Local y
# OpenAI, cuyas respuestas tienen la misma forma)
# --------------------------------------------------------------------------

def _parse_openai_style_message(payload: dict) -> AssistantTurn:
    """Convierte `{"choices": [{"message": {...}}], ...}` (forma de
    `/chat/completions`) en un `AssistantTurn` normalizado."""
    try:
        choice = payload["choices"][0]
        message = choice["message"]
    except (KeyError, IndexError, TypeError) as exc:
        raise AgentError(
            f"Respuesta con forma inesperada (sin choices[0].message): {payload!r}"[:500]
        ) from exc

    text = message.get("content")
    raw_tool_calls = message.get("tool_calls") or []
    tool_calls: list[ToolCall] = []
    for raw in raw_tool_calls:
        try:
            fn = raw["function"]
            name = fn["name"]
            arguments_raw = fn.get("arguments") or "{}"
            arguments = (
                json.loads(arguments_raw) if isinstance(arguments_raw, str) else dict(arguments_raw)
            )
        except (KeyError, TypeError, json.JSONDecodeError) as exc:
            raise AgentError(f"tool_call con forma inesperada: {raw!r}"[:500]) from exc
        tool_calls.append(ToolCall(id=str(raw.get("id", "")), name=name, arguments=arguments))

    return AssistantTurn(text=text, tool_calls=tuple(tool_calls))


def _tool_calling_hint(detail: str, tools: list[dict] | None, model: str) -> str:
    """Pista adicional cuando el fallo huele a 'el modelo no soporta tools'."""
    if tools and ("tool" in detail.lower() or "function" in detail.lower()):
        return (
            f" El modelo {model!r} probablemente no soporta tool-calling, o el "
            "servidor no expone esa capacidad."
        )
    return ""


# --------------------------------------------------------------------------
# LocalProvider — stdlib puro, cualquier servidor OpenAI-compatible
# --------------------------------------------------------------------------

class LocalProvider:
    """Backend `local`: cualquier servidor **OpenAI-compatible** (Ollama, LM
    Studio, vLLM, llama.cpp, OpenRouter, Groq…) vía `POST {base_url}/chat/completions`.
    Solo usa `urllib.request` de la librería estándar — ningún SDK de terceros.

    `base_url`: argumento explícito → `EMVY_LLM_BASE_URL` → por defecto
    `http://localhost:11434/v1` (Ollama). No requiere API key; si
    `EMVY_LLM_API_KEY` está presente (o se pasa `api_key`), se envía como
    `Authorization: Bearer <key>` (p.ej. para OpenRouter/Groq).
    """
    name = "local"

    def __init__(
        self,
        model: str | None = None,
        base_url: str | None = None,
        api_key: str | None = None,
        timeout: float = 120.0,
    ) -> None:
        self.model = model or os.environ.get("EMVY_LLM_MODEL") or DEFAULT_MODELS["local"]
        self.base_url = (base_url or os.environ.get("EMVY_LLM_BASE_URL") or DEFAULT_LOCAL_BASE_URL).rstrip("/")
        self._api_key = api_key or os.environ.get("EMVY_LLM_API_KEY")
        self.timeout = timeout

    def chat(self, system: str, messages: list[dict], tools: list[dict]) -> AssistantTurn:
        url = f"{self.base_url}/chat/completions"
        payload: dict = {
            "model": self.model,
            "messages": [{"role": "system", "content": system}, *messages],
            "stream": False,
        }
        if tools:
            payload["tools"] = tools

        headers = {"Content-Type": "application/json"}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"

        request = urllib.request.Request(
            url, data=json.dumps(payload).encode("utf-8"), headers=headers, method="POST"
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                body = response.read()
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace") if exc.fp else ""
            raise AgentError(
                f"El servidor LLM local ({url}) respondió HTTP {exc.code}: "
                f"{detail[:300]}" + _tool_calling_hint(detail, tools, self.model)
            ) from exc
        except urllib.error.URLError as exc:
            raise AgentError(
                f"No se pudo conectar al servidor LLM local en {url}: {exc.reason}"
            ) from exc

        try:
            parsed = json.loads(body)
        except json.JSONDecodeError as exc:
            raise AgentError(f"Respuesta no-JSON del servidor local ({url}).") from exc

        return _parse_openai_style_message(parsed)


def list_models(base_url: str | None = None, api_key: str | None = None, timeout: float = 10.0) -> list[str]:
    """`GET {base_url}/models` (OpenAI-compatible) → lista de ids de modelo, para
    llenar un desplegable en la UI. Lanza `AgentError` si el servidor no responde
    o la forma de la respuesta es inesperada."""
    resolved_base = (base_url or os.environ.get("EMVY_LLM_BASE_URL") or DEFAULT_LOCAL_BASE_URL).rstrip("/")
    url = f"{resolved_base}/models"
    headers = {"Accept": "application/json"}
    key = api_key or os.environ.get("EMVY_LLM_API_KEY")
    if key:
        headers["Authorization"] = f"Bearer {key}"

    request = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read()
    except (urllib.error.HTTPError, urllib.error.URLError) as exc:
        raise AgentError(f"No se pudo listar modelos en {url}: {exc}") from exc

    try:
        parsed = json.loads(body)
    except json.JSONDecodeError as exc:
        raise AgentError(f"Respuesta no-JSON al listar modelos ({url}).") from exc

    items = parsed.get("data") if isinstance(parsed, dict) else parsed
    ids: list[str] = []
    for item in items or []:
        if isinstance(item, dict) and "id" in item:
            ids.append(str(item["id"]))
        elif isinstance(item, str):
            ids.append(item)
    return ids


# --------------------------------------------------------------------------
# AnthropicProvider — import perezoso de `anthropic`
# --------------------------------------------------------------------------

def _to_anthropic_messages(messages: list[dict]) -> list[dict]:
    """Traduce el historial estilo OpenAI a la forma de la Messages API de
    Anthropic (bloques `tool_use`/`tool_result` en vez de `tool_calls`/rol `tool`)."""
    out: list[dict] = []
    for msg in messages:
        role = msg.get("role")
        if role == "user":
            out.append({"role": "user", "content": msg.get("content") or ""})
        elif role == "assistant":
            content: list[dict] = []
            text = msg.get("content")
            if text:
                content.append({"type": "text", "text": text})
            for call in msg.get("tool_calls") or []:
                fn = call.get("function", {})
                arguments_raw = fn.get("arguments") or "{}"
                arguments = (
                    json.loads(arguments_raw) if isinstance(arguments_raw, str) else dict(arguments_raw)
                )
                content.append(
                    {
                        "type": "tool_use",
                        "id": call.get("id", ""),
                        "name": fn.get("name", ""),
                        "input": arguments,
                    }
                )
            out.append({"role": "assistant", "content": content})
        elif role == "tool":
            out.append(
                {
                    "role": "user",
                    "content": [
                        {
                            "type": "tool_result",
                            "tool_use_id": msg.get("tool_call_id", ""),
                            "content": msg.get("content") or "",
                        }
                    ],
                }
            )
        else:
            raise AgentError(f"Rol de mensaje no soportado: {role!r}")
    return out


def _to_anthropic_tools(tools: list[dict]) -> list[dict]:
    """Traduce el catálogo estilo OpenAI (`{"type":"function","function":{...}}`)
    al formato plano de tools de Anthropic (`{"name","description","input_schema"}`)."""
    out: list[dict] = []
    for tool in tools or []:
        fn = tool.get("function", tool)
        out.append(
            {
                "name": fn["name"],
                "description": fn.get("description", ""),
                "input_schema": fn.get("parameters") or {"type": "object", "properties": {}},
            }
        )
    return out


class AnthropicProvider:
    """Backend `anthropic`: SDK oficial (`anthropic`), importado de forma
    perezosa — solo falla si de verdad se instancia esta clase sin el paquete
    instalado. Usa `ANTHROPIC_API_KEY` del entorno si no se pasa `api_key`."""
    name = "anthropic"

    def __init__(self, model: str | None = None, api_key: str | None = None, max_tokens: int = 4096) -> None:
        try:
            import anthropic  # noqa: PLC0415 (import perezoso intencional)
        except ImportError as exc:
            raise AgentError(
                "El SDK 'anthropic' no está instalado. Instala el extra opcional "
                "con: pip install 'emvyctl[agent]' (o 'pip install anthropic')."
            ) from exc

        self._anthropic = anthropic
        self.model = model or DEFAULT_MODELS["anthropic"]
        self.max_tokens = max_tokens
        self._client = anthropic.Anthropic(api_key=api_key) if api_key else anthropic.Anthropic()

    def chat(self, system: str, messages: list[dict], tools: list[dict]) -> AssistantTurn:
        kwargs: dict = {
            "model": self.model,
            "max_tokens": self.max_tokens,
            "system": system,
            "messages": _to_anthropic_messages(messages),
        }
        anthropic_tools = _to_anthropic_tools(tools)
        if anthropic_tools:
            kwargs["tools"] = anthropic_tools

        try:
            response = self._client.messages.create(**kwargs)
        except self._anthropic.APIError as exc:
            detail = str(exc)
            raise AgentError(
                f"Error del API de Anthropic: {detail}" + _tool_calling_hint(detail, tools, self.model)
            ) from exc

        text_parts: list[str] = []
        tool_calls: list[ToolCall] = []
        for block in response.content:
            block_type = getattr(block, "type", None)
            if block_type == "text":
                text_parts.append(block.text)
            elif block_type == "tool_use":
                tool_calls.append(
                    ToolCall(id=block.id, name=block.name, arguments=dict(block.input or {}))
                )

        if getattr(response, "stop_reason", None) == "refusal":
            raise AgentError("Anthropic rechazó la solicitud (stop_reason=refusal).")

        text = "\n".join(text_parts) if text_parts else None
        return AssistantTurn(text=text, tool_calls=tuple(tool_calls))


# --------------------------------------------------------------------------
# OpenAIProvider — import perezoso de `openai`
# --------------------------------------------------------------------------

class OpenAIProvider:
    """Backend `openai`: SDK oficial (`openai`), importado de forma perezosa.
    Usa `OPENAI_API_KEY` del entorno si no se pasa `api_key`. La forma de
    petición/respuesta es casi nativa — el contrato de este módulo ya es
    estilo OpenAI."""
    name = "openai"

    def __init__(self, model: str | None = None, api_key: str | None = None) -> None:
        try:
            import openai  # noqa: PLC0415 (import perezoso intencional)
        except ImportError as exc:
            raise AgentError(
                "El SDK 'openai' no está instalado. Instala el extra opcional "
                "con: pip install 'emvyctl[agent]' (o 'pip install openai')."
            ) from exc

        self._openai = openai
        self.model = model or DEFAULT_MODELS["openai"]
        self._client = openai.OpenAI(api_key=api_key) if api_key else openai.OpenAI()

    def chat(self, system: str, messages: list[dict], tools: list[dict]) -> AssistantTurn:
        kwargs: dict = {
            "model": self.model,
            "messages": [{"role": "system", "content": system}, *messages],
        }
        if tools:
            kwargs["tools"] = tools

        try:
            response = self._client.chat.completions.create(**kwargs)
        except self._openai.OpenAIError as exc:
            detail = str(exc)
            raise AgentError(
                f"Error del API de OpenAI: {detail}" + _tool_calling_hint(detail, tools, self.model)
            ) from exc

        choice = response.choices[0]
        message = choice.message
        text = message.content
        tool_calls: list[ToolCall] = []
        for call in getattr(message, "tool_calls", None) or []:
            try:
                arguments = json.loads(call.function.arguments or "{}")
            except json.JSONDecodeError as exc:
                raise AgentError(
                    f"Argumentos no-JSON en tool_call {call.function.name!r}."
                ) from exc
            tool_calls.append(ToolCall(id=call.id, name=call.function.name, arguments=arguments))

        return AssistantTurn(text=text, tool_calls=tuple(tool_calls))


# --------------------------------------------------------------------------
# Detección / resolución del proveedor
# --------------------------------------------------------------------------

def resolve_provider(
    provider: str | None = None,
    model: str | None = None,
    base_url: str | None = None,
) -> LLMProvider:
    """Resuelve qué `LLMProvider` usar. Orden de detección:

    1. `provider` explícito (argumento).
    2. `EMVY_LLM_PROVIDER` del entorno.
    3. `ANTHROPIC_API_KEY` presente → `anthropic`.
    4. `OPENAI_API_KEY` presente → `openai`.
    5. `EMVY_LLM_BASE_URL` presente (o `base_url` explícito) → `local`.

    Si nada de lo anterior aplica, lanza `AgentError` nombrando las variables de
    entorno que se pueden configurar. `model`/`base_url` se reenvían al
    constructor del proveedor elegido (cada uno tiene su propio modelo por
    defecto si no se especifica)."""
    chosen = provider or os.environ.get("EMVY_LLM_PROVIDER")
    if not chosen:
        if os.environ.get("ANTHROPIC_API_KEY"):
            chosen = "anthropic"
        elif os.environ.get("OPENAI_API_KEY"):
            chosen = "openai"
        elif base_url or os.environ.get("EMVY_LLM_BASE_URL"):
            chosen = "local"
        else:
            raise AgentError(
                "No se detectó ningún proveedor LLM configurado. Define una de estas "
                "variables de entorno: ANTHROPIC_API_KEY (usa Anthropic), "
                "OPENAI_API_KEY (usa OpenAI), EMVY_LLM_BASE_URL (servidor local "
                "OpenAI-compatible, p.ej. Ollama en http://localhost:11434/v1), o "
                "EMVY_LLM_PROVIDER=anthropic|openai|local explícitamente. El agente "
                "LLM es opcional — el resto de la suite funciona sin esto."
            )

    chosen = chosen.lower()
    if chosen == "anthropic":
        return AnthropicProvider(model=model)
    if chosen == "openai":
        return OpenAIProvider(model=model)
    if chosen == "local":
        return LocalProvider(model=model, base_url=base_url)
    raise AgentError(
        f"Proveedor LLM desconocido: {chosen!r}. Valores válidos: anthropic, openai, local."
    )
