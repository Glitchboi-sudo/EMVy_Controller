"""Replay de corpus ISO 8583 capturado, con `--freshen` opcional (puro + efecto).

Objetivo: re-ejecutar transacciones capturadas contra un switch/adquirente de
**laboratorio** para regresión de la capa de pagos. Dos modos:

- **verbatim**: reenvía los mensajes tal cual, con `dedupe()` quitando los
  reenvíos exactos (mismo STAN+RRN) que suele haber en una captura real
  (reintentos del terminal, timeouts).
- **`--freshen`**: además reescribe DE7 (fecha/hora de transmisión), DE11
  (STAN), DE12 (hora local), DE13 (fecha local) y DE37 (RRN) con una base
  aleatoria fresca — **DE55 (ICC/EMV) y los montos (DE4) quedan intactos**.
  Es la pregunta de investigación central: ¿el switch/host sigue aceptando
  (o el ARQC sigue "ligado") una transacción cuyos metadatos de fecha/STAN/RRN
  ya no coinciden con los originales?

El parseo del corpus y las transformaciones (`dedupe`/`freshen`) son **puros**
y testeables sin red; `replay()` es el único efecto (abre una conexión TCP vía
`payments.switch` y envía cada mensaje). Filosofía "degrade, never crash":
un elemento del corpus que no se puede interpretar como ISO 8583 se descarta,
no rompe el resto.
"""
from __future__ import annotations

import json
import random
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from ..core.hexutil import from_hex
from . import iso8583
from . import switch as switch_mod
from .switch import SwitchConfig

Message = tuple[str, dict[int, bytes]]


# ---------------------------------------------------------------------------
# Parseo liberal del corpus
# ---------------------------------------------------------------------------
def _coerce_message_bytes(item) -> bytes | None:
    """Intenta interpretar `item` como los bytes crudos de un mensaje ISO 8583.

    Acepta bytes/bytearray directos, un string hex (con separadores, vía
    `from_hex`) o un dict con alguna de las claves `hex`/`raw`/`message`/`msg`.
    Devuelve `None` (nunca lanza) si no reconoce el formato.
    """
    if isinstance(item, (bytes, bytearray)):
        return bytes(item)
    if isinstance(item, dict):
        for key in ("hex", "raw", "message", "msg"):
            if key in item:
                return _coerce_message_bytes(item[key])
        return None
    if isinstance(item, str):
        try:
            return from_hex(item)
        except ValueError:
            return None
    return None


def _collect_items(source) -> list:
    """Normaliza `source` (lista / bytes / str de archivo) a una lista de
    "candidatos a mensaje" sin interpretarlos todavía."""
    if isinstance(source, (list, tuple)):
        return list(source)
    if isinstance(source, (bytes, bytearray)):
        return [bytes(source)]
    if isinstance(source, str):
        stripped = source.lstrip()
        if stripped.startswith(("[", "{")):
            try:
                data = json.loads(source)
                return data if isinstance(data, list) else [data]
            except Exception:
                pass   # no era JSON válido: cae a texto plano por línea
        items: list[str] = []
        for line in source.splitlines():
            line = line.split("#", 1)[0].strip()   # descarta comentarios
            if line:
                items.append(line)
        return items
    return []


def parse_corpus(source) -> list[Message]:
    """Parsea un corpus de mensajes ISO 8583 capturados en `[(mti, fields)]`.

    Entrada liberal (lo que haya a mano de una captura real):
      - una **lista** de mensajes ya en memoria (bytes, o str hex, o dicts
        `{"hex": ...}`);
      - un **str** con el contenido de un archivo: una lista **JSON** (de hex
        strings o de dicts `{"hex"|"raw": ...}`), o texto plano con **un
        mensaje por línea** en hex (las líneas vacías y los comentarios `#`
        se ignoran — no es el hexlog de APDUs de `core.sessionlog`, que graba
        intercambios tarjeta↔lector, sino mensajes ISO 8583 completos);
      - **bytes** sueltos (un único mensaje).

    "Degrade, never crash": un elemento que no decodifica a bytes o que no
    parsea como ISO 8583 válido (`iso8583.parse`) se omite en silencio.
    """
    out: list[Message] = []
    for item in _collect_items(source):
        raw = _coerce_message_bytes(item)
        if not raw:
            continue
        try:
            mti, fields = iso8583.parse(raw)
        except Exception:
            continue
        out.append((mti, fields))
    return out


# ---------------------------------------------------------------------------
# Dedupe (verbatim)
# ---------------------------------------------------------------------------
def dedupe(messages: list[Message]) -> list[Message]:
    """Quita reenvíos exactos: mismo STAN (DE11) + RRN (DE37) ya visto.

    Un mensaje sin DE11 o sin DE37 (p.ej. un 0800 de sign-on) no tiene con qué
    deduplicarse y se conserva siempre. El orden de entrada se preserva.
    """
    seen: set[tuple[bytes, bytes]] = set()
    out: list[Message] = []
    for mti, fields in messages:
        stan, rrn = fields.get(11), fields.get(37)
        if stan is None or rrn is None:
            out.append((mti, fields))
            continue
        key = (bytes(stan), bytes(rrn))
        if key in seen:
            continue
        seen.add(key)
        out.append((mti, fields))
    return out


# ---------------------------------------------------------------------------
# Freshen
# ---------------------------------------------------------------------------
def _random_datetime(rng: random.Random) -> datetime:
    """Fecha/hora pseudoaleatoria determinista (a partir de `rng`) en un rango
    amplio; sólo sirve como base para DE7/12/13, no representa un instante
    real."""
    base = datetime(2020, 1, 1, tzinfo=timezone.utc)
    return base + timedelta(seconds=rng.randint(0, 5 * 365 * 24 * 3600))


def freshen(fields: dict[int, bytes], *, rng: random.Random) -> dict[int, bytes]:
    """Reescribe DE7/DE11/DE12/DE13/DE37 con una base aleatoria fresca.

    - DE7  (fecha/hora de transmisión, MMDDhhmmss BCD)
    - DE11 (STAN, BCD)
    - DE12 (hora local, hhmmss BCD)
    - DE13 (fecha local, MMDD BCD)
    - DE37 (RRN, 12 dígitos ASCII)

    **No toca** DE55 (ICC/EMV, incluido el ARQC) ni el monto (DE4): la pregunta
    de investigación es si el switch/host sigue aceptando —o el ARQC sigue
    "ligado" a— una transacción con metadatos de fecha/STAN/RRN distintos a
    los originales. Sólo reescribe los DE que ya estaban presentes en `fields`
    (no añade campos nuevos). `rng` se inyecta (p.ej. `random.Random(seed)`)
    para que el resultado sea reproducible en tests.
    """
    out = dict(fields)
    now = _random_datetime(rng)
    if 7 in out:
        out[7] = iso8583.bcd(now.strftime("%m%d%H%M%S"))
    if 11 in out:
        out[11] = iso8583.bcd(f"{rng.randint(0, 999999):06d}")
    if 12 in out:
        out[12] = iso8583.bcd(now.strftime("%H%M%S"))
    if 13 in out:
        out[13] = iso8583.bcd(now.strftime("%m%d"))
    if 37 in out:
        out[37] = f"{rng.randint(0, 999999999999):012d}".encode("ascii")
    return out


_freshen_fields = freshen   # referencia estable: `replay()` sombrea el nombre `freshen`


# ---------------------------------------------------------------------------
# Replay (efecto: envía por TCP vía payments.switch)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class ReplayResult:
    """Resultado de reenviar un mensaje del corpus."""
    mti: str
    request: bytes
    response: bytes = b""
    rc: str | None = None
    rc_meaning: str = ""
    freshened: bool = False

    def summary(self) -> str:
        arrow = "F" if self.freshened else "V"
        return f"[{arrow}] {self.mti} → F39={self.rc} ({self.rc_meaning})"


def _parse_response(resp: bytes) -> tuple[str, dict[int, bytes], str | None]:
    try:
        mti, fields = iso8583.parse(resp)
    except Exception:
        return "", {}, None
    return mti, fields, iso8583.response_field39(fields)


def replay(cfg: SwitchConfig, messages: list[Message], *, freshen: bool = False,
           rng: random.Random | None = None, exchange=switch_mod.exchange,
           connect=switch_mod._connect) -> list[ReplayResult]:
    """Reenvía un corpus de mensajes capturados contra `cfg.host:cfg.port`.

    Pipeline: `dedupe()` (quita reenvíos exactos) → si `freshen=True`,
    `freshen()` por mensaje (con `rng`, o uno sin semilla si no se pasa) →
    `switch.exchange()` por cada mensaje, reutilizando una única conexión TCP.
    Thin on purpose: toda la lógica de corpus vive en `dedupe`/`freshen`
    (puras, testeables sin red); esta función sólo orquesta el envío.

    `exchange`/`connect` son inyectables — por defecto los del `switch` real
    (TCP/TLS), pero un test offline puede pasar dobles falsos para no abrir
    ningún socket de verdad.
    """
    rng = rng or random.Random()
    msgs = dedupe(list(messages))
    results: list[ReplayResult] = []
    if not msgs:
        return results
    sock = connect(cfg)
    try:
        for mti, fields in msgs:
            use_fields = _freshen_fields(fields, rng=rng) if freshen else fields
            req = iso8583.build(mti, use_fields)
            resp = exchange(cfg, sock, req)
            _, _, rc = _parse_response(resp)
            results.append(ReplayResult(
                mti=mti, request=req, response=resp, rc=rc,
                rc_meaning=iso8583.response_meaning(rc), freshened=freshen,
            ))
    finally:
        try:
            sock.close()
        except Exception:
            pass
    return results
