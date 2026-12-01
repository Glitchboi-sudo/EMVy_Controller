"""Tests offline (sin red) de `emvy.readers.securelink`."""
from __future__ import annotations

import pytest

cryptography = pytest.importorskip("cryptography")

from emvy.readers import securelink


def test_make_identity_produces_cert_fingerprint_and_token():
    identity = securelink.make_identity()
    assert identity.cert_pem.startswith(b"-----BEGIN CERTIFICATE-----")
    assert identity.key_pem.startswith(b"-----BEGIN PRIVATE KEY-----")
    assert len(identity.fingerprint) == 64
    assert all(c in "0123456789abcdef" for c in identity.fingerprint)
    assert len(identity.token) == securelink.TOKEN_NBYTES
    # Dos identidades no deben compartir ni huella ni token.
    other = securelink.make_identity()
    assert other.fingerprint != identity.fingerprint
    assert other.token != identity.token


def test_pairing_string_roundtrip():
    identity = securelink.make_identity()
    s = securelink.pairing_string(identity, "203.0.113.5", 7654)
    assert s.startswith(securelink.PAIRING_PREFIX)

    pairing = securelink.parse_pairing(s)
    assert pairing.host == "203.0.113.5"
    assert pairing.port == 7654
    assert pairing.fp == identity.fingerprint
    assert pairing.token == identity.token


def test_save_and_load_identity_roundtrip(tmp_path):
    identity = securelink.make_identity()
    securelink.save_identity(identity, tmp_path / "id")

    loaded = securelink.load_identity(tmp_path / "id")
    assert loaded.cert_pem == identity.cert_pem
    assert loaded.key_pem == identity.key_pem
    assert loaded.fingerprint == identity.fingerprint
    assert loaded.token == identity.token

    # Permisos restrictivos en clave y token (si la plataforma lo soporta).
    key_mode = (tmp_path / "id" / "key.pem").stat().st_mode & 0o777
    token_mode = (tmp_path / "id" / "token.bin").stat().st_mode & 0o777
    assert key_mode == 0o600
    assert token_mode == 0o600


def test_load_or_create_creates_once_then_reuses(tmp_path):
    first = securelink.load_or_create(tmp_path / "id")
    second = securelink.load_or_create(tmp_path / "id")
    assert first.fingerprint == second.fingerprint
    assert first.token == second.token


def test_rotate_changes_token_and_pairing_string(tmp_path):
    original = securelink.load_or_create(tmp_path / "id")
    original_pairing = securelink.pairing_string(original, "127.0.0.1", 7654)

    rotated = securelink.rotate(tmp_path / "id")
    rotated_pairing = securelink.pairing_string(rotated, "127.0.0.1", 7654)

    assert rotated.token != original.token
    assert rotated_pairing != original_pairing

    # El pairing viejo ya no corresponde a lo guardado en disco.
    reloaded = securelink.load_identity(tmp_path / "id")
    assert reloaded.token == rotated.token
    assert reloaded.token != original.token


def test_refuse_insecure_bind_rejects_non_loopback_without_secure():
    with pytest.raises(securelink.SecureLinkError):
        securelink.refuse_insecure_bind("0.0.0.0", secure=False)
    with pytest.raises(securelink.SecureLinkError):
        securelink.refuse_insecure_bind("203.0.113.5", secure=False)


def test_refuse_insecure_bind_allows_loopback_or_explicit_secure():
    securelink.refuse_insecure_bind("127.0.0.1", secure=False)
    securelink.refuse_insecure_bind("localhost", secure=False)
    securelink.refuse_insecure_bind("0.0.0.0", secure=True)
    securelink.refuse_insecure_bind("203.0.113.5", secure=True)


def test_check_token_constant_time_accept_and_reject():
    token = securelink.make_identity().token
    assert securelink.check_token(token, token) is True
    wrong = bytes((b + 1) % 256 for b in token)
    assert securelink.check_token(token, wrong) is False
    assert securelink.check_token(token, b"") is False


@pytest.mark.parametrize(
    "malformed",
    [
        "",
        "not-a-pairing-string",
        "emvy1:",
        "emvy1:###not-base64###",
        "emvy1:" + "A" * 10000,  # demasiado largo tras el prefijo
    ],
)
def test_parse_pairing_rejects_malformed(malformed):
    with pytest.raises(securelink.SecureLinkError):
        securelink.parse_pairing(malformed)


def test_parse_pairing_rejects_bad_fields():
    import base64
    import json

    bad_port = securelink.PAIRING_PREFIX + base64.urlsafe_b64encode(
        json.dumps({"host": "x", "port": 99999, "fp": "a" * 64, "token": "aGk="}).encode()
    ).decode().rstrip("=")
    with pytest.raises(securelink.SecureLinkError):
        securelink.parse_pairing(bad_port)

    bad_fp = securelink.PAIRING_PREFIX + base64.urlsafe_b64encode(
        json.dumps({"host": "x", "port": 7654, "fp": "nothex", "token": "aGk="}).encode()
    ).decode().rstrip("=")
    with pytest.raises(securelink.SecureLinkError):
        securelink.parse_pairing(bad_fp)


def test_server_and_client_ssl_contexts_build():
    identity = securelink.make_identity()
    server_ctx = securelink.server_ssl_context(identity)
    client_ctx = securelink.client_ssl_context()
    assert client_ctx.verify_mode.name == "CERT_NONE"
    assert client_ctx.check_hostname is False
    # El contexto de servidor debe tener cargado un certificado (no hay API
    # pública para inspeccionarlo directamente; que no reviente al construir
    # ya ejercita `load_cert_chain` con los PEM generados).
    assert server_ctx is not None
