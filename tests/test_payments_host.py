"""Tests de emvy.payments.replay (corpus/freshen) y emvy.payments.scoping
(masking/allow-list). Todo offline: `replay()` se prueba con un `exchange`
falso inyectado, nunca contra un socket real."""
import json
import random

from emvy.core import track
from emvy.core.hexutil import from_hex
from emvy.payments import iso8583, replay, scoping
from emvy.payments.switch import SwitchConfig


def _sample_fields(stan="000001", rrn="000000000001", amount=1500):
    return {
        4: iso8583.bcd_amount(amount),
        7: iso8583.bcd("0101120000"),
        11: iso8583.bcd(stan),
        12: iso8583.bcd("120000"),
        13: iso8583.bcd("0101"),
        37: rrn.encode("ascii"),
        55: bytes.fromhex("9F020600000000150082021800"),
    }


# --- freshen -----------------------------------------------------------------
def test_freshen_is_deterministic_with_seeded_rng():
    fields = _sample_fields()
    out1 = replay.freshen(dict(fields), rng=random.Random(42))
    out2 = replay.freshen(dict(fields), rng=random.Random(42))
    assert out1 == out2


def test_freshen_changes_de7_11_12_13_37_but_not_amount_or_de55():
    fields = _sample_fields()
    out = replay.freshen(dict(fields), rng=random.Random(42))
    for de in (7, 11, 12, 13, 37):
        assert out[de] != fields[de], f"DE{de} debería cambiar"
    # DE55 (ICC/EMV) y el monto (DE4) quedan byte-idénticos
    assert out[4] == fields[4]
    assert out[55] == fields[55]


def test_freshen_different_seed_gives_different_output():
    fields = _sample_fields()
    out_a = replay.freshen(dict(fields), rng=random.Random(1))
    out_b = replay.freshen(dict(fields), rng=random.Random(2))
    assert out_a != out_b


def test_freshen_only_touches_present_fields():
    fields = {4: iso8583.bcd_amount(100), 11: iso8583.bcd("000001")}
    out = replay.freshen(dict(fields), rng=random.Random(5))
    assert set(out) == {4, 11}
    assert out[4] == fields[4]
    assert out[11] != fields[11]


# --- dedupe ------------------------------------------------------------------
def test_dedupe_removes_exact_resend_keeps_distinct():
    a = _sample_fields(stan="000001", rrn="000000000001")
    b = dict(a)                                    # mismo STAN+RRN: reenvío
    c = _sample_fields(stan="000002", rrn="000000000002")
    out = replay.dedupe([("0200", a), ("0200", b), ("0200", c)])
    assert len(out) == 2
    stans = [f[11] for _mti, f in out]
    assert stans == [iso8583.bcd("000001"), iso8583.bcd("000002")]


def test_dedupe_keeps_messages_without_stan_or_rrn():
    net_mgmt = {7: iso8583.bcd("0101120000")}      # sin DE11/DE37 (p.ej. 0800)
    out = replay.dedupe([("0800", net_mgmt), ("0800", dict(net_mgmt))])
    assert len(out) == 2                            # nada que deduplicar


# --- parse_corpus --------------------------------------------------------
def test_parse_corpus_accepts_hex_lines_file():
    msg = iso8583.build("0800", {11: iso8583.bcd("000001")})
    text = f"# comentario de cabecera\n{msg.hex().upper()}\n\n"
    out = replay.parse_corpus(text)
    assert len(out) == 1
    assert out[0][0] == "0800"


def test_parse_corpus_accepts_json_list_and_raw_list():
    msg = iso8583.build("0800", {11: iso8583.bcd("000002")})
    out_json = replay.parse_corpus(json.dumps([msg.hex().upper(), {"hex": msg.hex()}]))
    assert len(out_json) == 2

    out_list = replay.parse_corpus([msg, msg.hex().upper()])
    assert len(out_list) == 2


def test_parse_corpus_degrades_never_crashes_on_garbage():
    out = replay.parse_corpus(["not-hex-at-all", "", "   ", 12345])
    assert out == []


# --- replay (offline, exchange/connect falsos) --------------------------------
def test_replay_sends_each_message_and_collects_f39():
    fields = _sample_fields()
    messages = [("0200", fields)]
    cfg = SwitchConfig(host="switch.lab", port=12345)

    sent: list[bytes] = []

    def fake_connect(_cfg):
        return object()                             # ningún socket real

    def fake_exchange(_cfg, _sock, payload):
        sent.append(payload)
        return iso8583.build("0210", {39: b"00"})

    results = replay.replay(cfg, messages, connect=fake_connect, exchange=fake_exchange)
    assert len(sent) == 1
    assert len(results) == 1
    r = results[0]
    assert r.mti == "0200"
    assert r.rc == "00"
    assert "aprobada" in r.rc_meaning
    assert not r.freshened


def test_replay_freshen_true_marks_result_and_rewrites_request():
    fields = _sample_fields()
    messages = [("0200", fields)]
    cfg = SwitchConfig(host="switch.lab", port=12345)

    def fake_connect(_cfg):
        return object()

    def fake_exchange(_cfg, _sock, payload):
        return iso8583.build("0210", {39: b"05"})

    results = replay.replay(cfg, messages, freshen=True, rng=random.Random(9),
                            connect=fake_connect, exchange=fake_exchange)
    assert results[0].freshened
    _, parsed = iso8583.parse(results[0].request)
    assert parsed[11] != fields[11]                 # STAN fue reescrito
    assert parsed[4] == fields[4]                    # monto intacto
    assert parsed[55] == fields[55]                  # DE55 intacto


def test_replay_dedupes_before_sending():
    fields = _sample_fields()
    messages = [("0200", fields), ("0200", dict(fields))]   # reenvío exacto
    cfg = SwitchConfig(host="switch.lab", port=12345)
    calls = []

    results = replay.replay(
        cfg, messages,
        connect=lambda _cfg: object(),
        exchange=lambda _cfg, _sock, payload: (calls.append(payload) or
                                               iso8583.build("0210", {39: b"00"})),
    )
    assert len(calls) == 1
    assert len(results) == 1


# --- scoping: masking ----------------------------------------------------
def test_mask_pan_basic_cases():
    assert scoping.mask_pan("4111111111111111") == "411111******1111"
    assert scoping.mask_pan("1234") == "****"
    assert scoping.mask_pan("123456789") == "*****6789"


def test_mask_fields_masks_de2_and_track2():
    t2hex = track.build_track2_emv("4111111111111111", "2512", "201")
    fields = {2: iso8583.bcd("4111111111111111"), 35: from_hex(t2hex),
              4: iso8583.bcd_amount(100)}
    masked = scoping.mask_fields(fields)
    assert masked[2] == b"411111******1111"
    assert b"411111******1111" in masked[35]
    assert masked[4] == fields[4]                    # el monto no se toca


# --- scoping: test PAN awareness + allow-list fail-closed --------------------
def test_is_test_pan_true_and_false():
    assert scoping.is_test_pan("4111111111111111")
    assert scoping.is_test_pan("400000123456")
    assert not scoping.is_test_pan("4999888877776666")


def test_check_scope_no_allow_means_no_restriction():
    fields = {2: iso8583.bcd("4999888877776666")}
    assert scoping.check_scope([("0200", fields)], allow=None) == []


def test_check_scope_fails_closed_on_allow_list():
    allowed_pan = "4111111111111111"
    other_pan = "5500000000000004"
    messages = [("0200", {2: iso8583.bcd(allowed_pan)}),
                ("0200", {2: iso8583.bcd(other_pan)})]
    violations = scoping.check_scope(messages, allow={allowed_pan})
    assert len(violations) == 1
    assert "fuera de --allow" in violations[0]
    assert other_pan not in violations[0]             # el PAN completo va enmascarado


def test_check_scope_empty_allow_blocks_everything():
    fields = {2: iso8583.bcd("4111111111111111")}
    violations = scoping.check_scope([("0200", fields)], allow=set())
    assert len(violations) == 1


def test_check_scope_abort_on_live_pan():
    live_pan = "4999888877776666"                     # no coincide con ningún BIN de prueba
    violations = scoping.check_scope(
        [("0200", {2: iso8583.bcd(live_pan)})],
        allow=None, abort_on_live_pan=True,
    )
    assert len(violations) == 1
    assert "no es de prueba" in violations[0]
