"""Identidad TLS autofirmada + pairing estilo SSH para el proxy remoto de tarjeta.

Modela el `secure_link.py` de atrium (ver `docs/atrium/05-relay-mitm-y-hardware.md`,
Fase 3): en vez de confiar en una CA, el lado "tarjeta" (servidor) genera una
**identidad** (certificado autofirmado + clave privada + un token aleatorio) y
emite un **pairing string** — `emvy1:eyJ...` — que el operador copia a mano (o
por un canal fuera de banda) a la máquina del terminal/POS. Ese string trae todo
lo que el cliente necesita para conectar con seguridad:

  * `host`/`port` — dónde está el proxy.
  * `fp` — huella SHA-256 del certificado del servidor, para **pinning**: el
    cliente no valida contra una CA, compara la huella real del certificado
    presentado en el handshake contra la del pairing y aborta si no coincide
    (defensa contra MITM en la red local/VPN por la que viaje el proxy).
  * `token` — un secreto compartido que el cliente manda tras el handshake TLS
    y el servidor compara en **tiempo constante** (`hmac.compare_digest`).

`rotate()` regenera certificado y token, invalidando cualquier pairing string
emitido antes (igual que "pair --rotate" en atrium).

Este módulo **no abre sockets** (eso vive en `readers.remote`); solo construye
identidad, pairing string y los `ssl.SSLContext` que usa el proxy. La única
dependencia pesada es `cryptography` (extra `[relay]`), y se importa de forma
**perezosa** dentro de las funciones que la necesitan (generar/leer huella del
certificado) para que EMVy siga arrancando sin ella — igual que los backends
`nfc`/`msr` degradan si falta su dependencia opcional.

**Nunca** se loguea ni se imprime la clave privada o el token: lo único seguro
de mostrar es la huella y el pairing string completo (que el operador debe
tratar como un secreto de un solo uso, igual que una contraseña).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import ssl
from dataclasses import dataclass
from pathlib import Path

#: Prefijo del pairing string (análogo a "atrium1:" en atrium).
PAIRING_PREFIX = "emvy1:"

#: Límite defensivo: un pairing string legítimo no debería acercarse a esto.
MAX_PAIRING_LEN = 4096

#: Tamaño del token de pairing (256 bits).
TOKEN_NBYTES = 32

#: Nombres de host que se consideran loopback sin necesitar `secure=True`.
_LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1", "0:0:0:0:0:0:0:1"}


class SecureLinkError(RuntimeError):
    """Error de identidad, pairing o pinning del proxy remoto seguro."""


def _require_cryptography():
    """Importa `cryptography` perezosamente; error claro si falta el extra."""
    try:
        import cryptography  # noqa: F401
    except ImportError as exc:
        raise SecureLinkError(
            "Falta la dependencia 'cryptography' para el proxy remoto seguro. "
            "Instala el extra: pip install 'emvyctl[relay]' (o "
            "uv pip install --python .venv -e '.[relay]')"
        ) from exc


@dataclass(frozen=True)
class Identity:
    """Identidad del lado servidor (donde está la tarjeta real).

    `cert_pem`/`key_pem`: certificado autofirmado y su clave privada, en PEM.
    `fingerprint`: SHA-256 (hex, minúsculas) del certificado en DER — es lo
    único de aquí que viaja dentro del pairing string. `token`: secreto
    aleatorio que el cliente debe presentar tras el handshake TLS.
    """

    cert_pem: bytes
    key_pem: bytes
    fingerprint: str
    token: bytes

    def __repr__(self) -> str:  # pragma: no cover - defensa en logs/tracebacks
        return f"Identity(fingerprint={self.fingerprint[:12]}…)"


@dataclass(frozen=True)
class Pairing:
    """Lo que trae un pairing string ya decodificado."""

    host: str
    port: int
    fp: str
    token: bytes

    def __repr__(self) -> str:  # pragma: no cover - nunca mostrar el token
        return f"Pairing(host={self.host!r}, port={self.port}, fp={self.fp[:12]}…)"


# ---------------------------------------------------------------------------
# Generación / persistencia de identidad
# ---------------------------------------------------------------------------
def make_identity() -> Identity:
    """Genera una identidad nueva: par de claves EC + certificado autofirmado
    + token aleatorio. Requiere `cryptography` (extra `[relay]`)."""
    _require_cryptography()
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "emvy-relay")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=3650))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("emvy-relay")]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_der = cert.public_bytes(serialization.Encoding.DER)
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    fingerprint = hashlib.sha256(cert_der).hexdigest()
    token = secrets.token_bytes(TOKEN_NBYTES)
    return Identity(cert_pem=cert_pem, key_pem=key_pem, fingerprint=fingerprint, token=token)


def _fingerprint_from_cert_pem(cert_pem: bytes) -> str:
    """Recalcula la huella SHA-256 (DER) a partir de un certificado en PEM."""
    _require_cryptography()
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    cert = x509.load_pem_x509_certificate(cert_pem)
    der = cert.public_bytes(serialization.Encoding.DER)
    return hashlib.sha256(der).hexdigest()


def save_identity(identity: Identity, path: str | os.PathLike) -> None:
    """Persiste una identidad en `path` (se crea el directorio si falta).

    Tres ficheros: `cert.pem`, `key.pem` (modo 0600) y `token.bin` (modo
    0600). Nunca registra su contenido en ningún log."""
    dirpath = Path(path)
    dirpath.mkdir(parents=True, exist_ok=True)
    cert_path = dirpath / "cert.pem"
    key_path = dirpath / "key.pem"
    token_path = dirpath / "token.bin"

    cert_path.write_bytes(identity.cert_pem)
    key_path.write_bytes(identity.key_pem)
    token_path.write_bytes(identity.token)
    for p in (key_path, token_path):
        try:
            os.chmod(p, 0o600)
        except OSError:  # pragma: no cover - plataformas sin chmod POSIX
            pass


def load_identity(path: str | os.PathLike) -> Identity:
    """Carga una identidad previamente guardada con `save_identity`."""
    dirpath = Path(path)
    cert_path = dirpath / "cert.pem"
    key_path = dirpath / "key.pem"
    token_path = dirpath / "token.bin"
    if not (cert_path.exists() and key_path.exists() and token_path.exists()):
        raise SecureLinkError(f"No hay identidad guardada en {dirpath}")
    cert_pem = cert_path.read_bytes()
    key_pem = key_path.read_bytes()
    token = token_path.read_bytes()
    fingerprint = _fingerprint_from_cert_pem(cert_pem)
    return Identity(cert_pem=cert_pem, key_pem=key_pem, fingerprint=fingerprint, token=token)


def load_or_create(path: str | os.PathLike) -> Identity:
    """Carga la identidad en `path`, o la genera y la guarda si no existe."""
    try:
        return load_identity(path)
    except SecureLinkError:
        identity = make_identity()
        save_identity(identity, path)
        return identity


def rotate(path: str | os.PathLike) -> Identity:
    """Regenera certificado + token (nueva `Identity`) y la guarda en `path`,
    **invalidando** cualquier pairing string emitido antes (equivalente a
    `pair --rotate` en atrium)."""
    identity = make_identity()
    save_identity(identity, path)
    return identity


# ---------------------------------------------------------------------------
# Pairing string: "emvy1:" + base64url(json({host,port,fp,token}))
# ---------------------------------------------------------------------------
def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64url_decode(s: str) -> bytes:
    s = s.strip()
    missing = (-len(s)) % 4
    return base64.urlsafe_b64decode(s + ("=" * missing))


def pairing_string(identity: Identity, host: str, port: int) -> str:
    """Construye el pairing string a compartir con el otro extremo.

    Trae la huella del certificado (para pinning) y el token (para auth);
    quien lo reciba puede conectar sin necesitar ningún otro secreto."""
    payload = {
        "host": host,
        "port": int(port),
        "fp": identity.fingerprint,
        "token": base64.urlsafe_b64encode(identity.token).decode("ascii"),
    }
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    return PAIRING_PREFIX + _b64url_encode(raw)


def parse_pairing(s: str) -> Pairing:
    """Decodifica y valida un pairing string; rechaza cualquier cosa
    malformada, truncada o descomunalmente larga."""
    if not isinstance(s, str) or not s or len(s) > MAX_PAIRING_LEN:
        raise SecureLinkError(
            "pairing string inválido (vacío, tipo incorrecto o demasiado largo)"
        )
    if not s.startswith(PAIRING_PREFIX):
        raise SecureLinkError(f"pairing string debe empezar con {PAIRING_PREFIX!r}")

    body = s[len(PAIRING_PREFIX):]
    try:
        raw = _b64url_decode(body)
        payload = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise SecureLinkError("pairing string malformado (base64/JSON inválido)") from exc

    if not isinstance(payload, dict):
        raise SecureLinkError("pairing string malformado (no es un objeto JSON)")

    try:
        host = str(payload["host"])
        port = int(payload["port"])
        fp = str(payload["fp"]).lower()
        token = _b64url_decode(str(payload["token"]))
    except Exception as exc:
        raise SecureLinkError("pairing string incompleto (faltan campos)") from exc

    if not (0 < port < 65536):
        raise SecureLinkError("puerto inválido en pairing string")
    if len(fp) != 64 or any(c not in "0123456789abcdef" for c in fp):
        raise SecureLinkError("huella (fingerprint) inválida en pairing string")
    if not token:
        raise SecureLinkError("token vacío en pairing string")

    return Pairing(host=host, port=port, fp=fp, token=token)


# ---------------------------------------------------------------------------
# Autenticación en tiempo constante
# ---------------------------------------------------------------------------
def check_token(expected: bytes, received: bytes) -> bool:
    """Compara dos tokens en **tiempo constante** (`hmac.compare_digest`):
    evita que un atacante infiera el token byte a byte cronometrando la
    respuesta del servidor."""
    return hmac.compare_digest(bytes(expected), bytes(received))


# ---------------------------------------------------------------------------
# Guardas de bind
# ---------------------------------------------------------------------------
def refuse_insecure_bind(host: str, secure: bool) -> None:
    """Igual que atrium: niega bindear fuera de loopback salvo que se pida
    explícitamente `secure=True` (el operador asume el riesgo a sabiendas,
    p.ej. porque la interfaz ya está detrás de una VPN/túnel propio)."""
    normalized = (host or "").strip().lower()
    is_loopback = normalized in _LOOPBACK_HOSTS or normalized.startswith("127.")
    if not is_loopback and not secure:
        raise SecureLinkError(
            f"Negado bindear en {host!r} fuera de loopback sin 'secure=True' "
            "(pásalo explícitamente si de verdad quieres escuchar en esa interfaz)"
        )


# ---------------------------------------------------------------------------
# Contextos TLS
# ---------------------------------------------------------------------------
def server_ssl_context(identity: Identity) -> ssl.SSLContext:
    """`SSLContext` de servidor cargado con el certificado/clave de `identity`.

    `ssl.SSLContext.load_cert_chain` solo acepta rutas de fichero, así que se
    escribe el PEM a ficheros temporales (borrados antes de devolver el
    contexto, tanto en éxito como en error)."""
    import tempfile

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    fd_cert, cert_path = tempfile.mkstemp(suffix=".pem", prefix="emvy-relay-cert-")
    fd_key, key_path = tempfile.mkstemp(suffix=".pem", prefix="emvy-relay-key-")
    try:
        with os.fdopen(fd_cert, "wb") as f:
            f.write(identity.cert_pem)
        with os.fdopen(fd_key, "wb") as f:
            f.write(identity.key_pem)
        ctx.load_cert_chain(cert_path, key_path)
    finally:
        for p in (cert_path, key_path):
            try:
                os.unlink(p)
            except OSError:
                pass
    return ctx


def client_ssl_context() -> ssl.SSLContext:
    """`SSLContext` de cliente **sin** validación por CA: no hay una de por
    medio (el certificado es autofirmado). La defensa contra MITM es el
    pinning de huella, que se hace aparte tras el handshake (ver
    `remote.connect`), no aquí."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx
