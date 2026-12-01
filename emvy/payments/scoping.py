"""Scoping y masking de PAN/pistas para pruebas ISO 8583 (puro, sin IO).

Dos preocupaciones de higiene de engagement, baratas y de alto valor:

- **Masking**: no dejar el PAN (ni las pistas) en claro en capturas/exports
  (`<proyecto>/transactions/`, corpus de replay guardados, etc).
- **Scoping**: acotar qué tarjetas puede tocar una sesión de pruebas —
  allow-list que **falla cerrado** (sin autorización explícita, no se asume
  "permitido"), más una señal de alerta si aparece un PAN que no es de una red
  de prueba conocida ("PAN vivo" en un entorno que debería ser sólo de
  laboratorio).

Nada de esto reemplaza el acuerdo de alcance del engagement; es una red de
seguridad barata para no reenviar o loguear por accidente un PAN real.
"""
from __future__ import annotations

from dataclasses import dataclass

from ..core import track
from . import iso8583

# BINs bien conocidos de tarjetas de PRUEBA (sandboxes públicos de
# Visa/Mastercard/Amex/Discover, los mismos que aparecen en cualquier
# documentación de integración). Sirven sólo como heurística best-effort
# ("¿esto huele a tarjeta de prueba?"), no como lista exhaustiva ni oficial.
DEFAULT_TEST_BINS: tuple[str, ...] = (
    "400000",   # Visa — sandbox genérico
    "411111",   # Visa — 4111 1111 1111 1111, el PAN de prueba más citado
    "424242",   # Visa — tarjeta de prueba (Stripe y similares)
    "450875",   # Visa debit — sandbox común
    "510510",   # Mastercard — sandbox
    "520000",   # Mastercard — sandbox
    "550000",   # Mastercard — 5500 00.. sandbox
    "555555",   # Mastercard — tarjeta de prueba (Stripe y similares)
    "340000",   # American Express — sandbox
    "370000",   # American Express — sandbox
    "601100",   # Discover — sandbox
    "601111",   # Discover — sandbox
)


def _digits(value: str) -> str:
    return "".join(ch for ch in str(value) if ch.isdigit())


def _pan_digits_from_de2(raw: bytes) -> str:
    """DE2 va en BCD (ver `iso8583.bcd`); decodifica y quita el relleno 'F'.
    Degrada a cadena vacía si no es decodificable."""
    try:
        return iso8583.unbcd(raw).rstrip("Ff")
    except Exception:
        return ""


# ---------------------------------------------------------------------------
# Masking
# ---------------------------------------------------------------------------
def mask_pan(pan: str) -> str:
    """Enmascara un PAN: conserva el BIN (primeros 6) y los últimos 4 dígitos,
    el resto se reemplaza por '*'. Un PAN de 10 dígitos o menos no alcanza
    para separar BIN+últimos 4 sin solaparse, así que sólo conserva los
    últimos 4 (o se enmascara entero si tiene 4 dígitos o menos)."""
    d = _digits(pan)
    n = len(d)
    if n <= 4:
        return "*" * n
    if n <= 10:
        return "*" * (n - 4) + d[-4:]
    return d[:6] + "*" * (n - 10) + d[-4:]


def _mask_track_field(raw: bytes) -> bytes:
    """Enmascara el PAN dentro de un Track2 EMV (tag 57 / DE35/DE45). Si no
    parsea como Track2, devuelve `raw` sin tocar (degrade, never crash)."""
    t2 = track.parse_track2_emv(raw)
    if t2 is None:
        return raw
    masked = f"{mask_pan(t2.pan)}D{t2.expiry}{t2.service_code}{t2.discretionary}"
    return masked.encode("ascii")


def mask_fields(fields: dict[int, bytes]) -> dict[int, bytes]:
    """Enmascara DE2 (PAN) y las pistas (DE35/DE45) de un mensaje ya parseado.

    Pensado para **exportar/loguear** (capturas, `transactions/`, corpus de
    replay guardados), no para reconstruir un mensaje ISO 8583 válido: el
    valor enmascarado se codifica como ASCII (puede contener '*', que no es
    BCD válido), así que el resultado de esta función no debe pasarse de
    vuelta a `iso8583.build`. Los demás DE no se tocan.
    """
    out = dict(fields)
    if 2 in out:
        pan = _pan_digits_from_de2(out[2])
        if pan:
            out[2] = mask_pan(pan).encode("ascii")
    for de in (35, 45):
        if de in out:
            out[de] = _mask_track_field(out[de])
    return out


# ---------------------------------------------------------------------------
# PAN de prueba / scoping
# ---------------------------------------------------------------------------
def is_test_pan(pan: str, *, test_bins: tuple[str, ...] = DEFAULT_TEST_BINS) -> bool:
    """True si `pan` empieza con un BIN conocido de tarjeta de prueba."""
    d = _digits(pan)
    return any(d.startswith(b) for b in test_bins)


@dataclass(frozen=True)
class ScopeViolation:
    """Una violación de alcance detectada en un mensaje del corpus."""
    index: int
    pan_masked: str
    reason: str

    def __str__(self) -> str:
        return f"[{self.index}] PAN {self.pan_masked}: {self.reason}"


def check_scope(messages, *, allow: set[str] | None = None,
                abort_on_live_pan: bool = False,
                test_bins: tuple[str, ...] = DEFAULT_TEST_BINS) -> list[str]:
    """Verifica un corpus `[(mti, fields)]` contra el alcance acordado.

    **Falla cerrado**: si `allow` no es `None`, cualquier PAN (o su BIN de 6
    dígitos) que no esté exactamente en `allow` es una violación — un `allow`
    vacío (`set()`) bloquea el corpus entero, nunca se interpreta como "sin
    restricción" (eso es sólo `allow=None`, el valor por defecto). Si además
    `abort_on_live_pan` es verdadero, cualquier PAN que no sea de una red de
    prueba conocida (`is_test_pan`) también se reporta, haya o no `allow`.

    Un mensaje sin DE2 (PAN) o con un DE2 no decodificable se omite del
    chequeo (no hay PAN que acotar). Devuelve la lista de violaciones en
    texto legible; lista vacía = corpus dentro de alcance.
    """
    violations: list[str] = []
    for idx, (_mti, fields) in enumerate(messages):
        raw = fields.get(2)
        if not raw:
            continue
        pan = _pan_digits_from_de2(raw)
        if not pan:
            continue
        masked = mask_pan(pan)
        if allow is not None:
            bin6 = pan[:6]
            if pan not in allow and bin6 not in allow:
                violations.append(str(ScopeViolation(idx, masked, "fuera de --allow (fail-closed)")))
        if abort_on_live_pan and not is_test_pan(pan, test_bins=test_bins):
            violations.append(str(ScopeViolation(idx, masked, "PAN no es de prueba (--abort-on-live-pan)")))
    return violations
