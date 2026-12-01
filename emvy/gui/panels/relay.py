"""Panel Relay (GUI): editor mínimo de **cadenas de relay** (P3 de
`docs/salmg/plexus.md`, alcance mínimo elegido: editor YAML + validar +
traza de ejecución — **no** un lienzo de nodos con drag-and-drop).

Edita un `core.relaygraph.Graph` como YAML, lo valida
(`relaygraph.validate`), muestra el orden de la cadena (`relaygraph.chain`) y
lo corre sin hardware (`relaychain.run_graph`, p.ej. el rig estrella
`probe → mutation → capture`) mostrando cada intercambio.
"""
from __future__ import annotations

import html

from PySide6.QtGui import QFont
from PySide6.QtWidgets import (
    QHBoxLayout, QLabel, QPlainTextEdit, QPushButton, QTextEdit, QVBoxLayout,
    QWidget,
)

from ...core import relaychain, relaygraph
from ..icons import icon
from ..theme import ACCENT_FG, ERROR, SUCCESS, TEXT, WARNING
from ..worker import submit

_MONO = QFont("JetBrains Mono"); _MONO.setStyleHint(QFont.Monospace); _MONO.setPointSize(10)

# Ejemplo autoexplicativo: el rig estrella de Plexus —
# sonda (pregunta) → mutación (reescribe al vuelo) → captura (contesta) —
# corre sin hardware ni tarjeta, solo con una SESIÓN grabada del proyecto (el
# nodo 'capture' reproduce `<proyecto>/sessions/<sid>.json` — un LogSession
# con el intercambio completo, no un volcado de `captures/*.json`).
_EXAMPLE = """\
version: 1
name: ejemplo
nodes:
  - id: sonda
    type: probe
    at: [0, 0]
    config:
      depth: standard
  - id: mutacion
    type: mutation
    at: [1, 0]
    config:
      playbook:
        response_mutations:
          - {tag: "5F20", mode: replace, value: "41", enabled: true}
  - id: tarjeta
    type: capture
    at: [2, 0]
    config:
      path: sessions/demo.json
      strict: true
edges:
  - from: sonda:card
    to: mutacion:terminal
  - from: mutacion:card
    to: tarjeta:terminal
"""


class RelayGraphPanel(QWidget):
    """Editor YAML + validar + traza de ejecución para un grafo de relay."""

    def __init__(self, win) -> None:
        super().__init__()
        self.win = win

        sub = QLabel("Cadena de relay: edita el grafo en YAML (nodos + aristas), "
                     "valídalo y córrelo. El nodo 'capture' reproduce una SESIÓN "
                     "grabada (<proyecto>/sessions/<sid>.json, pestaña Sesiones), "
                     "no un volcado de captura. Sin lienzo de nodos — eso queda "
                     "fuera de este alcance mínimo; ver docs/salmg/plexus.md.")
        sub.setWordWrap(True); sub.setProperty("hint", "true")

        self._yaml = QPlainTextEdit(); self._yaml.setFont(_MONO)
        self._yaml.setPlainText(_EXAMPLE)

        validate_b = QPushButton("Validar"); validate_b.clicked.connect(self._validate)
        validate_b.setIcon(icon("check-circle"))
        chain_b = QPushButton("Mostrar cadena"); chain_b.clicked.connect(self._show_chain)
        chain_b.setIcon(icon("activity"))
        run_b = QPushButton("Ejecutar"); run_b.clicked.connect(self._run)
        run_b.setProperty("accent", True)
        run_b.setIcon(icon("play", color=ACCENT_FG))
        row = QHBoxLayout()
        row.addWidget(validate_b); row.addWidget(chain_b); row.addWidget(run_b)
        row.addStretch(1)

        self._out = QTextEdit(readOnly=True); self._out.setFont(_MONO)

        lay = QVBoxLayout(self)
        lay.addWidget(sub)
        lay.addWidget(self._yaml, 1)
        lay.addLayout(row)
        lay.addWidget(QLabel("Resultado"))
        lay.addWidget(self._out, 1)

    # -- helpers --------------------------------------------------------------
    def _load_graph(self) -> "relaygraph.Graph | None":
        text = self._yaml.toPlainText()
        try:
            return relaygraph.Graph.from_yaml(text)
        except relaygraph.GraphError as e:
            self._out.clear()
            self._line(f"grafo inválido: {e}", ERROR)
            return None
        except Exception as e:  # noqa: BLE001 - p.ej. PyYAML ausente
            self._out.clear()
            self._line(str(e), ERROR)
            return None

    def _line(self, text: str, color: str = TEXT) -> None:
        """Una línea de salida, coloreada (rojo error / ámbar aviso / normal)."""
        self._out.append(f'<span style="color:{color};">{html.escape(text)}</span>')

    # -- Validar ----------------------------------------------------------------
    def _validate(self) -> None:
        graph = self._load_graph()
        if graph is None:
            return
        self._out.clear()
        problems = relaygraph.validate(graph)
        if not problems:
            self._line("✓ válido — sin hallazgos.", SUCCESS)
            return
        for p in problems:
            if p.blocking:
                marker, color = "✗", ERROR
            else:
                marker, color = "⚠", WARNING
            where = f" [{p.node_id}]" if p.node_id else ""
            self._line(f"{marker} {p.message}{where}", color)

    # -- Mostrar cadena -----------------------------------------------------------
    def _show_chain(self) -> None:
        graph = self._load_graph()
        if graph is None:
            return
        self._out.clear()
        steps = relaygraph.chain(graph)
        if not steps:
            self._line("Sin cadena: no hay un nodo que solo pregunte enlazado a "
                       "uno que conteste.", WARNING)
            return
        self._line("Orden de la cadena:")
        for i, node in enumerate(steps):
            arrow = "  " if i == 0 else "→ "
            self._line(f"{arrow}{node.name} ({node.id}: {node.type})")

    # -- Ejecutar (fuera del hilo GUI) --------------------------------------------
    def _run(self) -> None:
        graph = self._load_graph()
        if graph is None:
            return
        self._out.clear()
        self._line(f"Ejecutando «{graph.name}»…")
        submit(self.win.pool, lambda: relaychain.run_graph(graph),
               on_result=self._on_run_result,
               on_error=self._on_run_error)

    def _on_run_result(self, result) -> None:
        self._out.clear()
        self._line(f"Cadena: {' → '.join(result.node_order)}")
        self._line("")
        for ex in result.exchanges:
            mark = " (mutado por: %s)" % ", ".join(ex.mutated_by) if ex.mutated_by else ""
            color = ACCENT_FG if ex.mutated_by else TEXT
            self._line(f"→ {ex.command}", color)
            self._line(f"← {ex.response}{mark}", color)
        if result.warnings:
            self._line("")
            self._line("Avisos:", WARNING)
            for p in result.warnings:
                self._line(f"  ⚠ {p.message}", WARNING)
        if result.summary:
            self._line("")
            for line in result.summary:
                self._line(line)

    def _on_run_error(self, message: str) -> None:
        """`relaychain.RelayError` (grafo rechazado / nodo sin implementación
        offline) o `relaygraph.GraphError`: el mensaje ya es de cara al usuario."""
        self._out.clear()
        self._line(f"✗ {message}", ERROR)
