"""Agente LLM (opcional) — capa de proveedor + orquestador sobre el núcleo de EMVy.

Todo este paquete es **opcional**: la suite funciona completa sin API key ni SDK
instalado. Ver `emvy.agent.provider` para el contrato `LLMProvider` y los
backends (`anthropic`, `openai`, `local`).
"""
from __future__ import annotations
