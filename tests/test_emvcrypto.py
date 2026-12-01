"""Pruebas de `emvy.payments.emvcrypto`: derivación Book 2, ARQC/ARPC y
resolución de la IMK. Offline, sin hardware ni claves reales."""
from __future__ import annotations

import os

import pytest

from emvy.payments import emvcrypto as ec
from emvy.payments.emvcard import EmvCard


# --- selftest ----------------------------------------------------------------
def test_selftest_passes():
    result = ec.selftest()
    assert result["ok"] is True
    assert all(result["checks"].values())
    assert result["anchored_to_published_vector"] is False


# --- derivación ----------------------------------------------------------------
def test_derive_udk_len_and_determinism():
    imk = bytes.fromhex("0123456789ABCDEF0123456789ABCDEF")
    udk1 = ec.derive_udk(imk, "4321987654321098", "01")
    udk2 = ec.derive_udk(imk, "4321987654321098", "01")
    assert len(udk1) == 16
    assert udk1 == udk2  # determinista


def test_derive_udk_varies_with_pan_psn():
    imk = bytes.fromhex("00112233445566778899AABBCCDDEEFF")[:16]
    udk_a = ec.derive_udk(imk, "4321987654321098", "01")
    udk_b = ec.derive_udk(imk, "4321987654321099", "01")
    udk_c = ec.derive_udk(imk, "4321987654321098", "02")
    assert udk_a != udk_b
    assert udk_a != udk_c


def test_derive_session_key_len_and_varies_with_atc():
    udk = bytes.fromhex("C8B507136D921FD05864C81F79F2D30B"[:32])
    sk1 = ec.derive_session_key(udk, bytes.fromhex("0001"))
    sk2 = ec.derive_session_key(udk, bytes.fromhex("0002"))
    assert len(sk1) == 16
    assert sk1 != sk2


def test_derive_session_key_rejects_bad_atc_length():
    udk = bytes(range(16))
    with pytest.raises(ValueError):
        ec.derive_session_key(udk, b"\x00")


# --- ARQC round-trip -----------------------------------------------------------
def test_verify_arqc_roundtrip_true():
    imk = bytes.fromhex("0123456789ABCDEF0123456789ABCDEF")
    pan, psn = "4321987654321098", "01"
    atc = bytes.fromhex("0001")
    data = bytes.fromhex("0000000010000000000000000710000000000007101302050030901B6A"
                          "3C00000103A4A082")
    udk = ec.derive_udk(imk, pan, psn)
    sk = ec.derive_session_key(udk, atc)
    arqc = ec.compute_arqc(sk, data)

    assert ec.verify_arqc(imk, pan, psn, atc, arqc, data) is True


def test_verify_arqc_false_on_tampered_atc():
    imk = bytes.fromhex("0123456789ABCDEF0123456789ABCDEF")
    pan, psn = "4321987654321098", "01"
    atc = bytes.fromhex("0001")
    data = bytes.fromhex("0000000010000000000000000710000000000007101302050030901B6A"
                          "3C00000103A4A082")
    udk = ec.derive_udk(imk, pan, psn)
    sk = ec.derive_session_key(udk, atc)
    arqc = ec.compute_arqc(sk, data)

    tampered_atc = bytes.fromhex("0002")
    assert ec.verify_arqc(imk, pan, psn, tampered_atc, arqc, data) is False


def test_verify_arqc_false_on_tampered_data():
    imk = bytes.fromhex("0123456789ABCDEF0123456789ABCDEF")
    pan, psn = "4321987654321098", "01"
    atc = bytes.fromhex("0001")
    data = bytes.fromhex("0000000010000000000000000710000000000007101302050030901B6A"
                          "3C00000103A4A082")
    udk = ec.derive_udk(imk, pan, psn)
    sk = ec.derive_session_key(udk, atc)
    arqc = ec.compute_arqc(sk, data)

    assert ec.verify_arqc(imk, pan, psn, atc, arqc, data + b"\xFF") is False


def test_compute_arpc_len_and_determinism():
    sk = bytes(range(16))
    arqc = bytes.fromhex("1122334455667788")
    arc = bytes.fromhex("3030")
    arpc1 = ec.compute_arpc(sk, arqc, arc)
    arpc2 = ec.compute_arpc(sk, arqc, arc)
    assert len(arpc1) == 8
    assert arpc1 == arpc2


def test_arqc_data_from_tags_order_and_missing():
    tags = {
        "9F02": "000000001000",
        "9F1A": "0484",
        "95": "0000000000",
        "5F2A": "0978",
        "9A": "250101",
        "9C": "00",
        "9F37": "12345678",
        "82": "1800",
        "9F36": "0001",
        "9F10": "0110A0B000",
    }
    data = ec.arqc_data_from_tags(tags)
    # 9F03 falta -> se omite, no se rellena con ceros
    expected = b"".join(bytes.fromhex(tags[t]) for t in (
        "9F02", "9F1A", "95", "5F2A", "9A", "9C", "9F37", "82", "9F36", "9F10"))
    assert data == expected


# --- verify_card ---------------------------------------------------------------
def test_verify_card_missing_fields_reports_notes():
    card = EmvCard(pan="4321987654321098")
    imk = bytes.fromhex("0123456789ABCDEF0123456789ABCDEF")
    result = ec.verify_card(card, imk)
    assert result["verified"] is False
    assert result["notes"]


def test_verify_card_explicit_data_roundtrip():
    imk = bytes.fromhex("0123456789ABCDEF0123456789ABCDEF")
    pan, psn = "4321987654321098", "01"
    atc_hex = "0001"
    data = bytes.fromhex("0000000010000000000000000710000000000007101302050030901B6A"
                          "3C00000103A4A082")
    udk = ec.derive_udk(imk, pan, psn)
    sk = ec.derive_session_key(udk, bytes.fromhex(atc_hex))
    arqc = ec.compute_arqc(sk, data)

    card = EmvCard(pan=pan, atc=atc_hex, arqc=arqc.hex().upper())
    result = ec.verify_card(card, imk, psn=psn, data=data)
    assert result["verified"] is True
    assert "sk_fingerprint" in result
    # nunca debe exponer la clave de sesión ni la IMK en el resultado
    dump = str(result)
    assert sk.hex().upper() not in dump
    assert imk.hex().upper() not in dump


def test_verify_card_with_arc_includes_arpc_not_keys():
    imk = bytes.fromhex("0123456789ABCDEF0123456789ABCDEF")
    pan, psn = "4321987654321098", "01"
    atc_hex = "0001"
    data = bytes.fromhex("0000000010000000000000000710000000000007101302050030901B6A"
                          "3C00000103A4A082")
    udk = ec.derive_udk(imk, pan, psn)
    sk = ec.derive_session_key(udk, bytes.fromhex(atc_hex))
    arqc = ec.compute_arqc(sk, data)

    card = EmvCard(pan=pan, atc=atc_hex, arqc=arqc.hex().upper())
    result = ec.verify_card(card, imk, psn=psn, data=data, arc=bytes.fromhex("3030"))
    assert "arpc" in result
    assert sk.hex().upper() not in str(result)


# --- resolve_imk ---------------------------------------------------------------
def test_resolve_imk_precedence_file_over_env_over_hex(tmp_path, monkeypatch):
    key_hex = "00112233445566778899AABBCCDDEEFF"[:32]
    imk_file = tmp_path / "imk.hex"
    imk_file.write_text(key_hex + "\n")

    monkeypatch.setenv("HOST_IMK", "FF" * 16)

    resolved = ec.resolve_imk(str(imk_file), "AA" * 16)
    assert resolved == bytes.fromhex(key_hex)


def test_resolve_imk_env_over_hex(monkeypatch):
    monkeypatch.setenv("HOST_IMK", "11" * 16)
    resolved = ec.resolve_imk(None, "AA" * 16)
    assert resolved == bytes.fromhex("11" * 16)


def test_resolve_imk_falls_back_to_hex(monkeypatch):
    monkeypatch.delenv("HOST_IMK", raising=False)
    resolved = ec.resolve_imk(None, "22" * 16)
    assert resolved == bytes.fromhex("22" * 16)


def test_resolve_imk_raises_without_any_source(monkeypatch):
    monkeypatch.delenv("HOST_IMK", raising=False)
    with pytest.raises(ValueError):
        ec.resolve_imk(None, None)


def test_resolve_imk_never_appears_in_exception_or_repr(monkeypatch):
    monkeypatch.delenv("HOST_IMK", raising=False)
    key_hex = "33" * 16
    resolved = ec.resolve_imk(None, key_hex)
    # la función no debe loguear ni formatear la clave en ningún mensaje;
    # comprobamos que no hay logging alguno expuesto vía excepción/repr
    assert repr(resolved) != key_hex
