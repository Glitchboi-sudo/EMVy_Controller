"""Tests del perfil de emulación MSD (`emvy.core.emulation`) — Fase N1 de
`docs/salmg/nfcopy.md`. Todo offline: TLV round-trip contra `core.tlv` y el
dispatcher `msd_send` probado como un `Transceiver` puro, sin hardware.

Las constantes `NFCOPY_*` son copia literal de los `VISAMSD[...]` de
`tmp/nfcopy/NFCopy.py` (con el SW9000 final recortado, porque ese SW no forma
parte del TLV sino de la respuesta APDU completa) — sirven para verificar que
los valores por defecto reproducen byte a byte el canned de NFCopy.
"""
from __future__ import annotations

from emvy.core import apdu, emulation, emvbits, tlv
from emvy.core.aids import PPSE
from emvy.core.hexutil import from_hex
from emvy.core.track import build_track2_emv, parse_track2_emv
from emvy.payments.emvcard import EmvCard

# --- Literal de NFCopy (tmp/nfcopy/NFCopy.py), SW final recortado -----------
NFCOPY_PPSE_FCI = bytes.fromhex(
    "6F23840E325041592E5359532E4444463031A511BF0C0E610C4F07A00000000310108701019000"
)[:-2]
NFCOPY_AID_FCI = bytes.fromhex(
    "6F1E8407A0000000031010A513500B56495341204352454449549F38039F66029000"
)[:-2]
NFCOPY_GPO = bytes.fromhex("80060080080101009000")[:-2]
NFCOPY_RECORD = bytes.fromhex(
    "70155713" + "4006884501025442d24092010339000037556f" + "9000"
)[:-2]


# ---------------------------------------------------------------------------
# Constructores: reproducen el canned de NFCopy byte a byte
# ---------------------------------------------------------------------------
def test_ppse_fci_matches_nfcopy_default():
    data = emulation.ppse_fci()
    assert data == NFCOPY_PPSE_FCI
    parsed = tlv.parse(data)
    assert parsed[0].tag == "6F"
    assert parsed[0].find("4F").value == emulation.DEFAULT_AID
    assert parsed[0].find("84").value == PPSE


def test_aid_fci_matches_nfcopy_default():
    data = emulation.aid_fci()
    assert data == NFCOPY_AID_FCI
    parsed = tlv.parse(data)
    assert parsed[0].tag == "6F"
    assert parsed[0].find("84").value == emulation.DEFAULT_AID
    assert parsed[0].find("50").value == b"VISA CREDIT"
    assert parsed[0].find("9F38").value == emulation.DEFAULT_PDOL


def test_gpo_msd_matches_nfcopy_default():
    data = emulation.gpo_msd()
    assert data == NFCOPY_GPO


def test_record_msd_matches_nfcopy_default():
    data = emulation.record_msd()
    assert data == NFCOPY_RECORD


# ---------------------------------------------------------------------------
# Round-trip BER-TLV (estructura válida) para cada canned
# ---------------------------------------------------------------------------
def test_all_canned_round_trip_through_tlv_parse():
    for data in (emulation.ppse_fci(), emulation.aid_fci(),
                 emulation.gpo_msd(), emulation.record_msd()):
        parsed = tlv.parse(data)
        assert len(parsed) == 1
        # encode(parse(data)) == data: parse/encode son inversos estructurales
        assert parsed.to_bytes() == data


# ---------------------------------------------------------------------------
# GPO formato 80: AIP=0080 -> MSD soportado, sin SDA/DDA/CDA
# ---------------------------------------------------------------------------
def test_gpo_msd_is_format_80_with_msd_aip():
    data = emulation.gpo_msd()
    parsed = tlv.parse(data)
    root = parsed[0]
    assert root.tag == "80"
    assert not root.constructed  # formato 80: plano, no un template anidado
    aip = root.value[:2]
    afl = root.value[2:]
    assert aip == emulation.DEFAULT_AIP_MSD == from_hex("0080")
    assert afl == emulation.DEFAULT_AFL

    flags = {f.name: f.is_set for f in emvbits.decode_aip(aip)}
    assert flags["SDA soportado"] is False
    assert flags["DDA soportado"] is False
    assert flags["CDA soportado"] is False
    assert flags["Modo EMV (contactless) soportado"] is True


def test_gpo_msd_has_no_cryptogram_tag77():
    # La distinción MSD vs qVSDC: nada de 77/9F26/9F27/9F36 en el GPO.
    data = emulation.gpo_msd()
    parsed = tlv.parse(data)
    assert parsed[0].tag != "77"
    assert parsed.find("9F26") is None
    assert parsed.find("9F27") is None


# ---------------------------------------------------------------------------
# Overrides: aid/label/pdol en los FCI
# ---------------------------------------------------------------------------
def test_ppse_fci_override_aid():
    custom_aid = from_hex("A0000000041010")
    data = emulation.ppse_fci(custom_aid)
    parsed = tlv.parse(data)
    assert parsed[0].find("4F").value == custom_aid


def test_aid_fci_override_label_and_pdol():
    custom_pdol = from_hex("9F02069F1A02")
    data = emulation.aid_fci(emulation.DEFAULT_AID, label=b"TEST LABEL", pdol=custom_pdol)
    parsed = tlv.parse(data)
    assert parsed[0].find("50").value == b"TEST LABEL"
    assert parsed[0].find("9F38").value == custom_pdol


def test_record_msd_pan_override_adds_tag_5A_without_touching_track2():
    data = emulation.record_msd(pan="5555444433332222")
    parsed = tlv.parse(data)
    rec = parsed[0]
    assert rec.find("5A").value == from_hex("5555444433332222")
    assert rec.find("57").value == emulation.DEFAULT_TRACK2


def test_record_msd_without_pan_has_only_track2_tag():
    data = emulation.record_msd()
    parsed = tlv.parse(data)
    assert parsed[0].find("5A") is None
    assert parsed[0].find("57") is not None


# ---------------------------------------------------------------------------
# msd_send: dispatcher — enruta los 4 comandos del terminal
# ---------------------------------------------------------------------------
def test_msd_send_routes_select_ppse():
    send = emulation.msd_send()
    r = send(apdu.select(PPSE, by_name=True))
    assert r.ok
    parsed = tlv.parse(r.data)
    assert parsed[0].tag == "6F"
    assert parsed[0].find("4F").value == emulation.DEFAULT_AID


def test_msd_send_routes_select_aid():
    send = emulation.msd_send()
    r = send(apdu.select(emulation.DEFAULT_AID, by_name=True))
    assert r.ok
    parsed = tlv.parse(r.data)
    assert parsed[0].find("9F38").value == emulation.DEFAULT_PDOL
    assert parsed[0].find("50").value == b"VISA CREDIT"


def test_msd_send_routes_gpo_format_80():
    send = emulation.msd_send()
    pdol_value = from_hex("8002")  # TTQ dummy de 2 bytes, como pide el PDOL
    r = send(apdu.get_processing_options(pdol_value))
    assert r.ok
    parsed = tlv.parse(r.data)
    assert parsed[0].tag == "80"
    assert parsed[0].value == emulation.DEFAULT_AIP_MSD + emulation.DEFAULT_AFL


def test_msd_send_routes_read_record():
    send = emulation.msd_send()
    r = send(apdu.read_record(1, 1))
    assert r.ok
    parsed = tlv.parse(r.data)
    assert parsed[0].find("57").value == emulation.DEFAULT_TRACK2


def test_msd_send_unknown_select_aid_returns_6A82():
    send = emulation.msd_send()
    r = send(apdu.select(from_hex("A0000000999999"), by_name=True))
    assert not r.ok
    assert r.sw_hex == "6A82"


def test_msd_send_unrelated_instruction_returns_error():
    send = emulation.msd_send()
    r = send(apdu.get_data(0x9F36))  # GET DATA: no forma parte del flujo MSD
    assert not r.ok


# ---------------------------------------------------------------------------
# Overrides en msd_send: pan/expiry/track2 explícitos
# ---------------------------------------------------------------------------
def test_msd_send_override_track2_explicit():
    custom_track2 = from_hex(build_track2_emv("1234567890123456", "3012", "101",
                                               "00000000000"))
    send = emulation.msd_send(track2=custom_track2)
    r = send(apdu.read_record(1, 1))
    parsed = tlv.parse(r.data)
    assert parsed[0].find("57").value == custom_track2


def test_msd_send_override_pan_expiry_rebuilds_track2_and_tag5A():
    send = emulation.msd_send(pan="4111111111111111", expiry="2601", include_pan_tag=True)
    r = send(apdu.read_record(1, 1))
    parsed = tlv.parse(r.data)
    rec = parsed[0]
    assert rec.find("5A").value == from_hex("4111111111111111")
    t2 = parse_track2_emv(rec.find("57").value)
    assert t2.pan == "4111111111111111"
    assert t2.expiry == "2601"


def test_msd_send_override_aid_used_in_ppse_and_select():
    custom_aid = from_hex("A0000000041010")
    send = emulation.msd_send(aid=custom_aid)
    r_ppse = send(apdu.select(PPSE, by_name=True))
    assert tlv.parse(r_ppse.data)[0].find("4F").value == custom_aid
    r_sel = send(apdu.select(custom_aid, by_name=True))
    assert r_sel.ok


# ---------------------------------------------------------------------------
# Integración con EmvCard (captura real -> emulación)
# ---------------------------------------------------------------------------
def test_msd_send_from_emvcard():
    track2_hex = build_track2_emv("4242424242424242", "3008", "110", "0000000000")
    card = EmvCard(pan="4242424242424242", track2=track2_hex, aid="A0000000041010")
    send = emulation.msd_send(card=card)

    r_sel = send(apdu.select(from_hex("A0000000041010"), by_name=True))
    assert r_sel.ok
    parsed = tlv.parse(r_sel.data)
    assert parsed[0].find("84").value == from_hex("A0000000041010")

    r_rec = send(apdu.read_record(1, 1))
    parsed_rec = tlv.parse(r_rec.data)
    assert parsed_rec[0].find("57").value == from_hex(track2_hex)


def test_msd_send_explicit_override_wins_over_card():
    card = EmvCard(pan="4242424242424242", aid="A0000000041010")
    explicit_aid = from_hex("A0000000031010")
    send = emulation.msd_send(card=card, aid=explicit_aid)
    r = send(apdu.select(PPSE, by_name=True))
    parsed = tlv.parse(r.data)
    assert parsed[0].find("4F").value == explicit_aid
