"""Tests de emvy.payments.dialects: dialectos YAML (con extends), detección
rankeada y cross-check DE55 ⇄ BER-TLV. 100% offline (sin tarjeta/lector)."""
import pytest

from emvy.core import tlv
from emvy.core.hexutil import from_hex
from emvy.payments import dialects as D
from emvy.payments.iso8583 import bcd


def _common_fields(pan_bytes: bytes) -> dict:
    return {
        2: pan_bytes,
        3: from_hex("000000"),
        4: bcd(str(500).zfill(12)),
        11: bcd("000001"),
        49: from_hex("0484"),
    }


# ---------------------------------------------------------------------------
# Carga de dialectos
# ---------------------------------------------------------------------------
def test_available_dialects():
    names = D.available_dialects()
    assert set(names) == {"iso8583-1987", "postilion", "base24"}


def test_load_dialect_base():
    d = D.load_dialect("iso8583-1987")
    assert d.name == "iso8583-1987"
    assert d.framing.mli == "none" and d.framing.tpdu_len == 0
    assert d.mti_encoding == "bcd"
    assert 2 in d.spec and d.spec[2].vartype == "llvar"


def test_extends_merges_and_overrides():
    base = D.load_dialect("iso8583-1987")
    post = D.load_dialect("postilion")
    # framing/mti SON distintos del padre (overridden)
    assert post.framing.mli == "2b_bin"
    assert post.mti_encoding == "ascii"
    # el DE2 fue sobreescrito a longitud ASCII...
    assert post.spec[2].len_enc == "ascii2"
    assert base.spec[2].len_enc == "bcd2"
    # ...pero el resto de los DEs se heredan intactos del padre
    assert post.spec[3] == base.spec[3]
    assert post.spec[49] == base.spec[49]
    assert len(post.spec) == len(base.spec)


def test_extends_base24_adds_private_field():
    base = D.load_dialect("iso8583-1987")
    b24 = D.load_dialect("base24")
    assert b24.framing.mli == "2b_bcd" and b24.framing.tpdu_len == 5
    assert b24.spec[48] != base.spec[48]        # override explícito
    assert b24.spec[48].len_enc == "bin2"
    assert b24.spec[2] == base.spec[2]           # el resto se hereda


def test_unknown_dialect_raises_dialecterror():
    with pytest.raises(D.DialectError):
        D.load_dialect("no-existe-este-dialecto")


# ---------------------------------------------------------------------------
# Round-trip build/parse por dialecto
# ---------------------------------------------------------------------------
def test_roundtrip_iso8583_1987():
    d = D.load_dialect("iso8583-1987")
    fields = _common_fields(bcd("4189143370041827"))
    msg = d.build("0200", fields)
    mti, parsed, tpdu = d.parse(msg)
    assert mti == "0200" and parsed == fields and tpdu == b""


def test_roundtrip_postilion():
    d = D.load_dialect("postilion")
    fields = _common_fields(b"4189143370041827")   # PAN con longitud ASCII
    msg = d.build("0200", fields)
    # el MLI (2 bytes binarios) debe declarar exactamente el resto del mensaje
    declared = int.from_bytes(msg[:2], "big")
    assert declared == len(msg) - 2
    mti, parsed, tpdu = d.parse(msg)
    assert mti == "0200" and parsed == fields and tpdu == b""


def test_roundtrip_base24_with_tpdu():
    d = D.load_dialect("base24")
    fields = _common_fields(bcd("4189143370041827"))
    tpdu = b"\x60\x00\x01\x00\x02"
    msg = d.build("0200", fields, tpdu=tpdu)
    mti, parsed, got_tpdu = d.parse(msg)
    assert mti == "0200" and parsed == fields and got_tpdu == tpdu


def test_build_rejects_de_outside_spec():
    d = D.load_dialect("iso8583-1987")
    with pytest.raises(D.DialectError):
        d.build("0200", {9999: b"\x00"})


# ---------------------------------------------------------------------------
# Detección de dialecto (rankeada)
# ---------------------------------------------------------------------------
def test_detect_dialect_ranks_iso8583_1987_first():
    d = D.load_dialect("iso8583-1987")
    msg = d.build("0200", _common_fields(bcd("4189143370041827")))
    ranked = D.detect_dialect(msg)
    assert ranked[0][0] == "iso8583-1987"
    assert ranked[0][1] > ranked[1][1]


def test_detect_dialect_ranks_postilion_first():
    d = D.load_dialect("postilion")
    msg = d.build("0200", _common_fields(b"4189143370041827"))
    ranked = D.detect_dialect(msg)
    assert ranked[0][0] == "postilion"
    assert ranked[0][1] == 1.0


def test_detect_dialect_ranks_base24_first():
    d = D.load_dialect("base24")
    msg = d.build("0200", _common_fields(bcd("4189143370041827")),
                  tpdu=b"\x60\x00\x01\x00\x02")
    ranked = D.detect_dialect(msg)
    assert ranked[0][0] == "base24"
    assert ranked[0][1] == 1.0


def test_detect_dialect_degrades_never_crashes_on_garbage():
    ranked = D.detect_dialect(b"\x00\x01\x02")   # basura, demasiado corta
    assert len(ranked) == 3
    assert all(score == 0.0 for _, score in ranked)


# ---------------------------------------------------------------------------
# Cross-check DE55 (ICC/EMV) vs DE planos
# ---------------------------------------------------------------------------
def _de55_with(amount_bcd: str, currency_hex: str, include_crypto=True) -> bytes:
    t = tlv.TLVList()
    t.append(tlv.tlv("9F02", bcd(amount_bcd)))
    t.append(tlv.tlv("5F2A", from_hex(currency_hex)))
    if include_crypto:
        t.append(tlv.tlv("9F36", from_hex("002F")))
        t.append(tlv.tlv("9F26", from_hex("D6F5B2E0E50B0F9C")))
        t.append(tlv.tlv("9F27", from_hex("80")))
        t.append(tlv.tlv("9F34", from_hex("1F0002")))
        t.append(tlv.tlv("95", from_hex("0000000000")))
    return tlv.encode(t)


def test_de55_crosscheck_consistent_message():
    de55 = _de55_with("000000000500", "0484")
    fields = {4: bcd("000000000500"), 49: from_hex("0484"), 55: de55}
    findings = D.de55_crosscheck(fields)
    assert any("coincide" in f for f in findings)
    assert not any("NO coincide" in f for f in findings)
    assert not any("Falta" in f for f in findings)


def test_de55_crosscheck_flags_amount_mismatch():
    de55 = _de55_with("000000000500", "0484")
    fields = {4: bcd("000000001000"), 49: from_hex("0484"), 55: de55}   # DE4 distinto
    findings = D.de55_crosscheck(fields)
    assert any("Monto NO coincide" in f for f in findings)


def test_de55_crosscheck_flags_currency_mismatch():
    de55 = _de55_with("000000000500", "0484")
    fields = {4: bcd("000000000500"), 49: from_hex("0840"), 55: de55}   # USD vs MXN
    findings = D.de55_crosscheck(fields)
    assert any("Moneda NO coincide" in f for f in findings)


def test_de55_crosscheck_flags_missing_crypto_tags():
    de55 = _de55_with("000000000500", "0484", include_crypto=False)
    fields = {4: bcd("000000000500"), 49: from_hex("0484"), 55: de55}
    findings = D.de55_crosscheck(fields)
    assert any("Falta 9F36" in f for f in findings)
    assert any("Falta 9F26" in f for f in findings)
    assert any("Falta 95" in f for f in findings)


def test_de55_crosscheck_no_de55():
    findings = D.de55_crosscheck({4: bcd("000000000500")})
    assert findings == ["(sin DE 55 / campo ICC — nada que cruzar)"]


def test_de55_crosscheck_garbage_de55_does_not_crash():
    findings = D.de55_crosscheck({55: b"\xFF\xFF\xFF"})
    assert isinstance(findings, list)
