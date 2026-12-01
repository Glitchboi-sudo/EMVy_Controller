"""Dialectos ISO 8583 (YAML, con `extends:`) + detección rankeada + cross-check
DE55 ⇄ BER-TLV.

**Solo dialectos genéricos**: la estructura pública del estándar ISO 8583:1987
y dos estilos de *framing* de transporte (TCP con MLI binario al estilo
Postilion; TPDU+MLI BCD al estilo BASE24). Nada de valores/campos propietarios
de ningún esquema de tarjeta (Visa/Mastercard/Amex) — ver `dialects/*.yaml`.

Puro y **sin dependencia dura de PyYAML**: `yaml` se importa de forma perezosa
dentro de `_load_yaml`, así que `import emvy.payments.dialects` no falla si el
paquete no está instalado; solo `load_dialect`/`available_dialects` (que sí
necesitan leer YAML) lo requieren y lanzan un error claro si falta.

Filosofía "degrade, never crash": `detect_dialect` nunca deja que un dialecto
mal formado o un mensaje corrupto tumbe la detección — cualquier fallo se
traduce en una puntuación baja, no en una excepción.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from ..core import tlv
from ..core.hexutil import from_hex, to_hex
from .iso8583 import (
    FieldSpec,
    _MTI_CLASS,
    _MTI_FUNCTION,
    _MTI_ORIGIN,
    _MTI_VERSION,
    bcd,
    pack_bitmap,
    unbcd,
    unpack_bitmap,
)

DIALECTS_DIR = Path(__file__).resolve().parent / "dialects"

# Tipos de framing soportados para el Message Length Indicator (MLI).
_MLI_KINDS = ("none", "2b_bin", "2b_bcd", "4b_ascii", "4b_bin")


class DialectError(RuntimeError):
    """Dialecto YAML ausente, mal formado, o PyYAML no instalado."""


def _lazy_yaml():
    try:
        import yaml  # type: ignore
    except ImportError as exc:  # pragma: no cover - depende del entorno
        raise DialectError(
            "Los dialectos ISO 8583 requieren PyYAML ('pip install pyyaml'); "
            "el resto del codec (iso8583.py) funciona sin él."
        ) from exc
    return yaml


# ---------------------------------------------------------------------------
# Modelo
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class Framing:
    """Parámetros de transporte antes del mensaje ISO 8583 en sí."""
    mli: str = "none"          # "none" | "2b_bin" | "2b_bcd" | "4b_ascii" | "4b_bin"
    tpdu_len: int = 0           # bytes de TPDU antepuestos (0 = sin TPDU)


@dataclass(frozen=True)
class Dialect:
    """Dialecto ISO 8583 resuelto (ya con `extends:` aplicado).

    `spec` es un `dict[int, FieldSpec]` — directamente compatible con
    `iso8583.build`/`iso8583.parse` cuando `mti_encoding == "bcd"` y
    `framing.mli == "none"` (el caso de `iso8583-1987`); para los demás,
    `Dialect.build`/`Dialect.parse` envuelven el framing/MTI propios.
    """
    name: str
    description: str = ""
    extends: str | None = None
    framing: Framing = field(default_factory=Framing)
    mti_encoding: str = "bcd"   # "ascii" | "bcd"
    spec: dict[int, FieldSpec] = field(default_factory=dict)

    # -- MTI --------------------------------------------------------------
    def _encode_mti(self, mti: str) -> bytes:
        m = mti.zfill(4)[-4:]
        if self.mti_encoding == "ascii":
            return m.encode("ascii")
        return bcd(m)

    def _decode_mti(self, data: bytes, i: int) -> tuple[str, int]:
        if self.mti_encoding == "ascii":
            return data[i:i + 4].decode("ascii", errors="replace"), i + 4
        return unbcd(data[i:i + 2]).zfill(4), i + 2

    def _mti_len(self) -> int:
        return 4 if self.mti_encoding == "ascii" else 2

    # -- MLI ----------------------------------------------------------------
    def _encode_mli(self, n: int) -> bytes:
        kind = self.framing.mli
        if kind == "none":
            return b""
        if kind == "2b_bin":
            return n.to_bytes(2, "big")
        if kind == "2b_bcd":
            return bcd(str(n).zfill(4))
        if kind == "4b_ascii":
            return str(n).zfill(4).encode("ascii")
        if kind == "4b_bin":
            return n.to_bytes(4, "big")
        raise DialectError(f"framing.mli desconocido: {kind}")

    def _mli_len(self) -> int:
        return {"none": 0, "2b_bin": 2, "2b_bcd": 2, "4b_ascii": 4, "4b_bin": 4}[self.framing.mli]

    def _decode_mli(self, data: bytes, i: int) -> tuple[int, int]:
        kind = self.framing.mli
        if kind == "none":
            return -1, i
        if kind == "2b_bin":
            return int.from_bytes(data[i:i + 2], "big"), i + 2
        if kind == "2b_bcd":
            return int(unbcd(data[i:i + 2])), i + 2
        if kind == "4b_ascii":
            return int(data[i:i + 4].decode("ascii", errors="replace") or "0"), i + 4
        if kind == "4b_bin":
            return int.from_bytes(data[i:i + 4], "big"), i + 4
        raise DialectError(f"framing.mli desconocido: {kind}")

    # -- campos (longitud extendida: BCD/binaria + ASCII) --------------------
    def _enc_field(self, de: int, value: bytes) -> bytes:
        spec = self.spec[de]
        if spec.vartype == "fixed":
            return bytes(value)
        return _enc_len_ext(spec.len_enc, len(value)) + bytes(value)

    def _dec_field(self, de: int, data: bytes, i: int) -> tuple[bytes, int]:
        spec = self.spec[de]
        if spec.vartype == "fixed":
            return data[i:i + spec.length], i + spec.length
        n, i = _dec_len_ext(spec.len_enc, data, i)
        return data[i:i + n], i + n

    # -- mensaje completo -----------------------------------------------------
    def build(self, mti: str, fields: dict[int, bytes], *, tpdu: bytes = b"") -> bytes:
        """Arma el mensaje completo: MLI + TPDU + MTI + bitmap + campos."""
        bits = set(fields)
        body = bytearray(self._encode_mti(mti))
        body += pack_bitmap(bits)
        for de in sorted(fields):
            if de not in self.spec:
                raise DialectError(f"DE {de} no está en el dialecto '{self.name}'")
            body += self._enc_field(de, fields[de])
        tpdu = bytes(tpdu) or bytes(self.framing.tpdu_len)
        if len(tpdu) != self.framing.tpdu_len:
            raise DialectError(
                f"TPDU de {len(tpdu)} bytes, el dialecto '{self.name}' espera {self.framing.tpdu_len}"
            )
        payload = tpdu + bytes(body)
        return self._encode_mli(len(payload)) + payload

    def parse(self, raw: bytes) -> tuple[str, dict[int, bytes], bytes]:
        """Inverso de `build`. Devuelve (mti, {DE: bytes}, tpdu)."""
        raw = bytes(raw)
        i = self._mli_len()
        tpdu = raw[i:i + self.framing.tpdu_len]
        i += self.framing.tpdu_len
        mti, i = self._decode_mti(raw, i)
        present, i = unpack_bitmap(raw, i)
        fields: dict[int, bytes] = {}
        for de in sorted(present):
            if de not in self.spec:
                raise DialectError(f"DE {de} presente pero no está en '{self.name}'")
            fields[de], i = self._dec_field(de, raw, i)
        return mti, fields, tpdu


# Extensión de longitudes: además de bcd2/bcd3/bin1/bin2 (iso8583.py), soporta
# longitudes puramente ASCII (común en dialectos "todo texto" sobre socket).
def _enc_len_ext(len_enc: str, n: int) -> bytes:
    if len_enc.startswith("ascii"):
        width = int(len_enc[5:] or "2")
        return str(n).zfill(width).encode("ascii")
    from .iso8583 import _enc_len
    return _enc_len(len_enc, n)


def _dec_len_ext(len_enc: str, data: bytes, i: int) -> tuple[int, int]:
    if len_enc.startswith("ascii"):
        width = int(len_enc[5:] or "2")
        return int(data[i:i + width].decode("ascii", errors="replace") or "0"), i + width
    from .iso8583 import _dec_len
    return _dec_len(len_enc, data, i)


# ---------------------------------------------------------------------------
# Carga YAML (con `extends:`)
# ---------------------------------------------------------------------------
def available_dialects(directory: Path | None = None) -> list[str]:
    """Nombres de los dialectos disponibles (archivos `<nombre>.yaml` en `directory`)."""
    d = directory or DIALECTS_DIR
    if not d.is_dir():
        return []
    return sorted(p.stem for p in d.glob("*.yaml"))


def _read_raw(name: str, directory: Path) -> dict:
    path = directory / f"{name}.yaml"
    if not path.is_file():
        raise DialectError(f"dialecto desconocido: '{name}' (no existe {path})")
    yaml = _lazy_yaml()
    try:
        with path.open("r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
    except Exception as exc:  # noqa: BLE001 - YAML malformado, etc.
        raise DialectError(f"'{name}.yaml' no es YAML válido: {exc}") from exc
    if not isinstance(data, dict):
        raise DialectError(f"'{name}.yaml' debe ser un mapeo YAML")
    return data


def _merge_raw(base: dict, child: dict) -> dict:
    """Deep-merge superficial (dicts anidados un nivel) con el hijo ganando."""
    out = dict(base)
    for key, value in child.items():
        if key == "extends":
            continue
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = {**out[key], **value}
        else:
            out[key] = value
    return out


def _resolve_raw(name: str, directory: Path, _seen: tuple[str, ...] = ()) -> dict:
    if name in _seen:
        raise DialectError(f"'extends' cíclico en dialectos: {' -> '.join(_seen + (name,))}")
    raw = _read_raw(name, directory)
    parent_name = raw.get("extends")
    if not parent_name:
        return raw
    parent = _resolve_raw(parent_name, directory, _seen + (name,))
    return _merge_raw(parent, raw)


def _field_spec_from_raw(de: int, d: dict) -> FieldSpec:
    vartype = d.get("vartype", "fixed")
    if vartype == "fixed":
        return FieldSpec(name=d.get("name", f"DE{de}"), vartype="fixed",
                          length=int(d.get("length", 0)))
    return FieldSpec(name=d.get("name", f"DE{de}"), vartype=vartype,
                      len_enc=d.get("len_enc", "bcd2"))


def load_dialect(name: str, directory: Path | None = None) -> Dialect:
    """Carga (resolviendo `extends:`) un dialecto por nombre desde `directory`
    (por defecto `emvy/payments/dialects/`)."""
    d = directory or DIALECTS_DIR
    raw = _resolve_raw(name, d)
    framing_raw = raw.get("framing") or {}
    mli = framing_raw.get("mli", "none")
    if mli not in _MLI_KINDS:
        raise DialectError(f"framing.mli inválido en '{name}': {mli!r}")
    framing = Framing(mli=mli, tpdu_len=int(framing_raw.get("tpdu_len", 0)))
    mti_encoding = (raw.get("mti") or {}).get("encoding", "bcd")
    if mti_encoding not in ("ascii", "bcd"):
        raise DialectError(f"mti.encoding inválido en '{name}': {mti_encoding!r}")
    fields_raw = raw.get("fields") or {}
    spec = {int(de): _field_spec_from_raw(int(de), fd) for de, fd in fields_raw.items()}
    return Dialect(
        name=raw.get("name", name),
        description=raw.get("description", ""),
        extends=None,  # ya resuelto
        framing=framing,
        mti_encoding=mti_encoding,
        spec=spec,
    )


# ---------------------------------------------------------------------------
# Detección de dialecto (rankeada por score, autoconsistencia)
# ---------------------------------------------------------------------------
def _score_dialect(dialect: Dialect, raw: bytes) -> float:
    """Puntúa (0..1) qué tan autoconsistente resulta `raw` bajo `dialect`.
    Nunca lanza: cualquier fallo de decodificación puntúa 0 en ese chequeo."""
    checks: list[float] = []
    n = len(raw)

    # 1) MLI: si el dialecto declara uno, ¿la longitud declarada concuerda
    #    con los bytes realmente disponibles tras el propio MLI?
    mli_len = dialect._mli_len()
    if mli_len:
        if n < mli_len:
            return 0.0
        try:
            declared, _ = dialect._decode_mli(raw, 0)
        except Exception:
            return 0.0
        remaining = n - mli_len
        checks.append(1.0 if declared == remaining else max(0.0, 1.0 - abs(declared - remaining) / max(remaining, 1)))
    else:
        checks.append(1.0)  # no hay MLI que contradecir

    # 2) ¿Alcanzan los bytes para TPDU + MTI + bitmap mínimo?
    min_len = mli_len + dialect.framing.tpdu_len + dialect._mti_len() + 8
    if n < min_len:
        return 0.0

    # 3) MTI plausible (versión/clase/función/origen conocidos)
    try:
        mti, fields, _tpdu = dialect.parse(raw)
    except Exception:
        return 0.0
    m = mti.zfill(4)[-4:]
    mti_hits = sum([
        m[0] in _MTI_VERSION,
        m[1] in _MTI_CLASS,
        m[2] in _MTI_FUNCTION,
        m[3] in _MTI_ORIGIN,
    ])
    checks.append(mti_hits / 4)

    # 4) todos los DE presentes están en el spec (si `parse` no lanzó, ya es
    #    cierto por construcción) + no hubo overrun/leftover
    try:
        rebuilt = dialect.build(mti, fields, tpdu=_tpdu)
    except Exception:
        checks.append(0.0)
    else:
        checks.append(1.0 if rebuilt == raw else max(0.0, 1.0 - abs(len(rebuilt) - len(raw)) / max(n, 1)))

    return sum(checks) / len(checks)


def detect_dialect(raw: bytes, directory: Path | None = None) -> list[tuple[str, float]]:
    """Rankea los dialectos disponibles por qué tan bien explican `raw`
    (score 0..1, descendente). "Degrade, never crash": un dialecto roto o un
    mensaje corrupto bajan el score a 0.0, nunca lanzan."""
    d = directory or DIALECTS_DIR
    results: list[tuple[str, float]] = []
    for name in available_dialects(d):
        try:
            dialect = load_dialect(name, d)
            score = _score_dialect(dialect, raw)
        except Exception:
            score = 0.0
        results.append((name, round(score, 4)))
    results.sort(key=lambda t: (-t[1], t[0]))
    return results


# ---------------------------------------------------------------------------
# Cross-check DE55 (ICC/EMV, BER-TLV) vs los DE planos del mensaje
# ---------------------------------------------------------------------------
def _de55_tlvs(value: bytes) -> tlv.TLVList | None:
    try:
        parsed = tlv.parse(value)
    except Exception:
        return None
    return parsed if parsed else None


def de55_crosscheck(fields: dict[int, bytes]) -> list[str]:
    """Compara el DE55 (ICC/EMV, BER-TLV) contra los DE planos del mensaje:
    ¿el monto/moneda del campo 55 coincide con DE4/DE49?, ¿están los tags de
    criptograma que se esperarían en una autorización EMV (9F36/9F26/9F27/
    9F34/95)? Devuelve hallazgos legibles en español, en el espíritu de
    `core.analyze`. Lista vacía = sin observaciones; "(sin DE 55…)" si no hay
    campo 55 que cruzar."""
    raw55 = fields.get(55)
    if not raw55:
        return ["(sin DE 55 / campo ICC — nada que cruzar)"]
    tlvs = _de55_tlvs(raw55)
    if tlvs is None:
        return ["DE 55 presente pero no parsea como BER-TLV válido"]

    findings: list[str] = []

    def de_digits(de: int) -> str | None:
        v = fields.get(de)
        return to_hex(v).upper().rstrip("F") if v else None

    def tag_hex(tag: str) -> str | None:
        hit = tlvs.find(tag)
        return to_hex(hit.value).upper() if hit else None

    # -- monto: DE4 vs 9F02 ---------------------------------------------------
    de4 = de_digits(4)
    t9f02 = tag_hex("9F02")
    if de4 is not None and t9f02 is not None:
        if de4.zfill(12) == t9f02.zfill(12):
            findings.append(f"Monto: DE4={de4} coincide con 9F02={t9f02}")
        else:
            findings.append(
                f"Monto NO coincide: DE4={de4} vs 9F02={t9f02} del campo 55 "
                "(posible manipulación del importe entre terminal y switch)"
            )
    elif de4 is not None and t9f02 is None:
        findings.append(f"DE4={de4} presente pero el campo 55 no trae 9F02 (monto autorizado)")

    # -- moneda: DE49 vs 5F2A --------------------------------------------------
    de49 = de_digits(49)
    t5f2a = tag_hex("5F2A")
    if de49 is not None and t5f2a is not None:
        if de49.zfill(4) == t5f2a.zfill(4):
            findings.append(f"Moneda: DE49={de49} coincide con 5F2A={t5f2a}")
        else:
            findings.append(f"Moneda NO coincide: DE49={de49} vs 5F2A={t5f2a} del campo 55")
    elif de49 is not None and t5f2a is None:
        findings.append(f"DE49={de49} presente pero el campo 55 no trae 5F2A (moneda)")

    # -- presencia de tags de criptograma esperables en autorización EMV -----
    expected = {
        "9F36": "ATC (contador de aplicación)",
        "9F26": "criptograma de aplicación (ARQC/TC/AAC)",
        "9F27": "CID (indicador de criptograma)",
        "9F34": "CVM Results",
        "95":   "TVR (Terminal Verification Results)",
    }
    for tag, label in expected.items():
        if tlvs.find(tag) is None:
            findings.append(f"Falta {tag} ({label}) en el campo 55")

    return findings
