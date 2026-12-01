"""Captura como tarjeta virtual: sirve una sesión grabada como un `Transceiver`.

Formaliza lo que `tests/fakecard.py` hace a mano para una tarjeta concreta: una
sesión grabada (`core.sessionlog.LogSession`, la que escribe
`SessionRecorder.save_all()` en `<proyecto>/sessions/<sid>.json`) se puede
reproducir como si fuera una tarjeta real conectada a un lector. Es el `card:
capture` del motor de cadenas de relay (`core.relaychain`) y también sirve
para demos/tests sin hardware, o para rejugar un engagement completo.

El emparejamiento de un comando entrante con una respuesta grabada es por
capas, de más a menos fiel:

    1. bytes exactos del comando     — igual que lo grabado, byte a byte
    2. CLA/INS/P1/P2                 — mismo comando con datos/Le distintos
    3. solo INS                      — mismo tipo de comando, cualquier parámetro
    4. 6D00 (INS no soportado)       — comodín final, solo si `strict=False`

Cada entrada grabada se sirve **como mucho una vez**, en el orden en que
aparece en la captura: un comando repetido (p.ej. dos SELECT PPSE seguidos en
una sesión que reintentó) avanza por la captura en vez de congelarse siempre
en la primera coincidencia — el mismo comportamiento que tendría la tarjeta
real que la generó.

Puro salvo `from_capture_file`, el único punto de E/S de este módulo (lee un
JSON de sesión guardado por `session.recorder`). Una captura de aplicación
(`session.model.CardDump`, la que escribe `capture_card()`) no sirve de
fuente aquí a propósito: guarda el *resumen* de una tarjeta (FCI, registros,
GET DATA), no la transcripción completa de comando→respuesta que hace falta
para reproducir un intercambio exacto — para eso está la grabación de sesión
(`-R`/`SessionRecorder`, o cualquiera de las UI que la envuelven).
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Sequence

from ..core import sessionlog
from ..core.apdu import APDU, Response, Transceiver
from ..core.intercept import to_apdu
from ..core.sessionlog import LogExchange

#: Lo que se sirve cuando no hay nada mejor y `strict=False`: INS no
#: soportado — el status word más honesto para "esta captura no vio esto".
_SW_FALLBACK = (0x6D, 0x00)


class RecordedCardError(RuntimeError):
    """La captura no tiene (ni por capas) una respuesta para este comando."""


class RecordedCard:
    """Sirve una secuencia de intercambios grabados (`LogExchange`) como un
    `Transceiver`. Ver el módulo para el orden de las capas de coincidencia.
    """

    def __init__(self, exchanges: Sequence[LogExchange], *, strict: bool = True) -> None:
        self._entries = list(exchanges)
        self._used = [False] * len(self._entries)
        self.strict = strict
        #: Contadores de uso, para que un test o un informe puedan decir qué
        #: tan fiel fue la reproducción sin tener que releer `matches`.
        self.calls = 0
        self.fallbacks = 0
        #: Qué capa resolvió cada llamada, en orden de llamada: "exact" |
        #: "cla-ins-p1-p2" | "ins" | "fallback".
        self.matches: list[str] = []

    def __call__(self, command: APDU | bytes) -> Response:
        cmd = to_apdu(command)
        self.calls += 1

        index, layer = self._find(cmd)
        if index is None:
            if self.strict:
                raise RecordedCardError(
                    f"la captura no tiene respuesta grabada para {cmd} "
                    "(ni siquiera por INS). Pasa strict=False para servir "
                    "6D00 en su lugar."
                )
            self.fallbacks += 1
            self.matches.append("fallback")
            return Response(b"", *_SW_FALLBACK)

        self._used[index] = True
        self.matches.append(layer)
        return self._entries[index].response

    def _find(self, cmd: APDU) -> tuple[int | None, str]:
        pending = [(i, ex) for i, ex in enumerate(self._entries) if not self._used[i]]

        for i, ex in pending:
            if ex.command.to_bytes() == cmd.to_bytes():
                return i, "exact"
        for i, ex in pending:
            other = ex.command
            if (other.cla, other.ins, other.p1, other.p2) == (
                cmd.cla, cmd.ins, cmd.p1, cmd.p2,
            ):
                return i, "cla-ins-p1-p2"
        for i, ex in pending:
            if ex.command.ins == cmd.ins:
                return i, "ins"
        return None, ""


def recorded_send(exchanges: Sequence[LogExchange], *, strict: bool = True) -> Transceiver:
    """Un `Transceiver` que reproduce `exchanges` — ver `RecordedCard`."""
    return RecordedCard(exchanges, strict=strict)


def _exchanges_from_json(text: str, *, source: str) -> list[LogExchange]:
    """Acepta una sesión (`LogSession`, dict con `exchanges`) o una lista de
    sesiones — el mismo formato que escribe
    `session.recorder.SessionRecorder.save_all()` y lee
    `session.recorder.load_session()`. Las sesiones se concatenan en el
    orden en que aparecen (una captura puede ser el `sessions.hexlog`
    convertido a JSON con varias conversaciones seguidas)."""
    raw = json.loads(text)
    docs = raw if isinstance(raw, list) else [raw]
    out: list[LogExchange] = []
    for doc in docs:
        if not isinstance(doc, dict) or "exchanges" not in doc:
            raise RecordedCardError(
                f"{source}: no tiene forma de sesión grabada (se esperaba una "
                'clave "exchanges"; ver core.sessionlog.LogSession). Un '
                "volcado de aplicación (session.model.CardDump) no sirve "
                "aquí: solo resume la tarjeta, no guarda el intercambio "
                "completo comando→respuesta."
            )
        out.extend(sessionlog.session_from_dict(doc).exchanges)
    return out


def from_capture_file(path: str | Path, *, strict: bool = True) -> Transceiver:
    """Carga una captura de disco y la sirve como tarjeta.

    Único punto de E/S de este módulo: lee un `<sid>.json` de
    `<proyecto>/sessions/` (o una lista de ellos concatenados) y devuelve el
    `Transceiver` que los reproduce.
    """
    text = Path(path).read_text(encoding="utf-8")
    exchanges = _exchanges_from_json(text, source=str(path))
    if not exchanges:
        raise RecordedCardError(f"{path}: la captura no tiene intercambios.")
    return recorded_send(exchanges, strict=strict)
