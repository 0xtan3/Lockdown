"""Authenticated backup envelope formats (LDBK1 passphrase, LDBK2 X.509 RSA-OAEP)."""

from __future__ import annotations

import datetime as dt
import json
import os
import secrets
import struct
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.x509.oid import NameOID

from lockdown.crypto.keyfile import write_keyfile_atomic
from lockdown.errors import CryptoError

LDBK_MAGIC = b"LDBK1"
LDBK2_MAGIC = b"LDBK2"
_SALT_LEN = 16
_NONCE_LEN = 12
_KEY_LEN = 32
_MIN_RSA_BITS = 2048
_SCRYPT_N = 2**15
_SCRYPT_R = 8
_SCRYPT_P = 1
_LEN_FMT = ">I"
_LEN_SIZE = struct.calcsize(_LEN_FMT)


def _derive_aes_key(passphrase: bytes, salt: bytes) -> bytes:
    return Scrypt(salt=salt, length=_KEY_LEN, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P).derive(
        passphrase
    )


def _pack_manifest(manifest: dict[str, Any] | None) -> bytes:
    raw = json.dumps(manifest or {}, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return struct.pack(_LEN_FMT, len(raw)) + raw


def _split_manifest_and_ciphertext(
    blob: bytes,
    offset: int,
) -> tuple[bytes, bytes, dict[str, Any]]:
    """Parse length-prefixed JSON manifest starting at offset; return (header, ciphertext, manifest)."""
    if offset + _LEN_SIZE > len(blob):
        raise CryptoError("Corrupted backup archive (truncated manifest header).")
    (manifest_len,) = struct.unpack(_LEN_FMT, blob[offset : offset + _LEN_SIZE])
    start = offset + _LEN_SIZE
    end = start + manifest_len
    if end >= len(blob):
        raise CryptoError("Corrupted backup archive (invalid manifest length).")
    try:
        manifest = json.loads(blob[start:end].decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CryptoError("Corrupted backup manifest metadata.") from exc
    if not isinstance(manifest, dict):
        raise CryptoError("Backup manifest metadata must be a JSON object.")
    return blob[:end], blob[end:], manifest


def _oaep_sha256() -> padding.OAEP:
    return padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )


def encrypt_bytes(
    plaintext: bytes,
    passphrase: bytes,
    *,
    manifest: dict[str, Any] | None = None,
) -> bytes:
    if not passphrase:
        raise CryptoError("Backup encryption passphrase cannot be empty.")
    salt = secrets.token_bytes(_SALT_LEN)
    nonce = secrets.token_bytes(_NONCE_LEN)
    header = LDBK_MAGIC + salt + nonce + _pack_manifest(manifest)
    ciphertext = AESGCM(_derive_aes_key(passphrase, salt)).encrypt(nonce, plaintext, header)
    return header + ciphertext


def decrypt_bytes(blob: bytes, passphrase: bytes) -> tuple[bytes, dict[str, Any]]:
    if not passphrase:
        raise CryptoError("Backup decryption passphrase cannot be empty.")
    fixed_len = len(LDBK_MAGIC) + _SALT_LEN + _NONCE_LEN + _LEN_SIZE
    if len(blob) < fixed_len or not blob.startswith(LDBK_MAGIC):
        raise CryptoError("Invalid backup archive format (missing LDBK1 header).")

    offset = len(LDBK_MAGIC)
    salt = blob[offset : offset + _SALT_LEN]
    offset += _SALT_LEN
    nonce = blob[offset : offset + _NONCE_LEN]
    offset += _NONCE_LEN
    header, ciphertext, manifest = _split_manifest_and_ciphertext(blob, offset)

    try:
        plaintext = AESGCM(_derive_aes_key(passphrase, salt)).decrypt(nonce, ciphertext, header)
    except InvalidTag as exc:
        raise CryptoError(
            "Backup decryption failed: wrong passphrase or archive has been tampered with."
        ) from exc
    return plaintext, manifest


def _load_rsa_public_key_from_cert(
    cert_pem: bytes,
    *,
    check_validity: bool = True,
) -> tuple[x509.Certificate, rsa.RSAPublicKey]:
    try:
        cert = x509.load_pem_x509_certificate(cert_pem)
    except Exception as exc:
        raise CryptoError(f"Invalid PEM X.509 certificate: {exc}") from exc

    if check_validity:
        now = dt.datetime.now(dt.UTC)
        if now < cert.not_valid_before_utc:
            raise CryptoError(
                f"Backup certificate is not valid yet (from {cert.not_valid_before_utc.isoformat()})."
            )
        if now > cert.not_valid_after_utc:
            raise CryptoError(
                f"Backup certificate expired on {cert.not_valid_after_utc.isoformat()}. "
                "Generate a new certificate before creating backups."
            )

    pub_key = cert.public_key()
    if not isinstance(pub_key, rsa.RSAPublicKey):
        raise CryptoError("Backup certificate must contain an RSA public key (2048 or 4096 bits).")
    if pub_key.key_size < _MIN_RSA_BITS:
        raise CryptoError(
            f"RSA key size {pub_key.key_size} bits is too small; minimum is {_MIN_RSA_BITS} bits."
        )
    return cert, pub_key


def _load_rsa_private_key(
    private_key_pem: bytes,
    password: bytes | None = None,
) -> rsa.RSAPrivateKey:
    try:
        priv = serialization.load_pem_private_key(private_key_pem, password=password)
    except TypeError as exc:
        raise CryptoError(
            "Private key is encrypted; supply its passphrase to decrypt this backup."
        ) from exc
    except Exception as exc:
        raise CryptoError(
            f"Failed to load PEM private key (wrong passphrase or invalid key): {exc}"
        ) from exc
    if not isinstance(priv, rsa.RSAPrivateKey):
        raise CryptoError("Backup decryption requires an RSA private key.")
    return priv


def cert_fingerprint_sha256(cert_pem: bytes) -> str:
    return x509.load_pem_x509_certificate(cert_pem).fingerprint(hashes.SHA256()).hex()


def is_private_key_encrypted(private_key_pem: bytes) -> bool:
    return b"ENCRYPTED PRIVATE KEY" in private_key_pem or b"Proc-Type: 4,ENCRYPTED" in private_key_pem


def generate_backup_certificate(
    cert_path: Path,
    key_path: Path,
    *,
    common_name: str = "lockdown-backup",
    days: int = 3650,
    key_size: int = 4096,
    key_passphrase: bytes | None = None,
    overwrite: bool = False,
) -> str:
    """Create a self-signed RSA X.509 cert + 0600 private key; return SHA-256 fingerprint."""
    if key_size < _MIN_RSA_BITS:
        raise CryptoError(f"RSA key size must be at least {_MIN_RSA_BITS} bits.")
    if days < 1:
        raise CryptoError("Certificate validity period must be at least 1 day.")
    if not overwrite:
        if cert_path.exists():
            raise CryptoError(f"Certificate already exists: {cert_path}. Pass --force to overwrite.")
        if key_path.exists():
            raise CryptoError(f"Private key already exists: {key_path}. Pass --force to overwrite.")

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    now = dt.datetime.now(dt.UTC)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(private_key.public_key()),
            critical=False,
        )
        .sign(private_key, hashes.SHA256())
    )

    enc: serialization.KeySerializationEncryption = (
        serialization.BestAvailableEncryption(key_passphrase)
        if key_passphrase
        else serialization.NoEncryption()
    )
    key_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=enc,
    )
    write_keyfile_atomic(key_path, key_pem, overwrite=overwrite)
    cert_path.parent.mkdir(parents=True, exist_ok=True)
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    os.chmod(cert_path, 0o644)
    return cert.fingerprint(hashes.SHA256()).hex()


def encrypt_bytes_with_cert(
    plaintext: bytes,
    cert_pem: bytes,
    *,
    manifest: dict[str, Any] | None = None,
    check_validity: bool = True,
) -> bytes:
    """Wrap a fresh 256-bit DEK with RSA-OAEP-SHA256 and encrypt plaintext with AES-256-GCM."""
    cert, pub_key = _load_rsa_public_key_from_cert(cert_pem, check_validity=check_validity)
    dek = secrets.token_bytes(_KEY_LEN)
    nonce = secrets.token_bytes(_NONCE_LEN)
    wrapped_dek = pub_key.encrypt(dek, _oaep_sha256())

    enriched = dict(manifest or {})
    enriched.setdefault("cert_fingerprint_sha256", cert.fingerprint(hashes.SHA256()).hex())
    header = (
        LDBK2_MAGIC
        + nonce
        + struct.pack(_LEN_FMT, len(wrapped_dek))
        + wrapped_dek
        + _pack_manifest(enriched)
    )
    return header + AESGCM(dek).encrypt(nonce, plaintext, header)


def decrypt_bytes_with_private_key(
    blob: bytes,
    private_key_pem: bytes,
    *,
    password: bytes | None = None,
) -> tuple[bytes, dict[str, Any]]:
    min_fixed = len(LDBK2_MAGIC) + _NONCE_LEN + _LEN_SIZE
    if len(blob) < min_fixed or not blob.startswith(LDBK2_MAGIC):
        raise CryptoError("Invalid backup archive format (missing LDBK2 header).")

    offset = len(LDBK2_MAGIC)
    nonce = blob[offset : offset + _NONCE_LEN]
    offset += _NONCE_LEN
    (wrapped_len,) = struct.unpack(_LEN_FMT, blob[offset : offset + _LEN_SIZE])
    offset += _LEN_SIZE
    if wrapped_len == 0 or offset + wrapped_len + _LEN_SIZE >= len(blob):
        raise CryptoError("Corrupted backup archive (invalid wrapped key length).")

    wrapped_dek = blob[offset : offset + wrapped_len]
    header, ciphertext, manifest = _split_manifest_and_ciphertext(blob, offset + wrapped_len)

    priv_key = _load_rsa_private_key(private_key_pem, password=password)
    try:
        dek = priv_key.decrypt(wrapped_dek, _oaep_sha256())
    except ValueError as exc:
        raise CryptoError(
            "Backup decryption failed: private key does not match the backup certificate "
            "or wrapped key was tampered with."
        ) from exc

    if len(dek) != _KEY_LEN:
        raise CryptoError("Corrupted backup archive (unexpected DEK size).")

    try:
        plaintext = AESGCM(dek).decrypt(nonce, ciphertext, header)
    except InvalidTag as exc:
        raise CryptoError(
            "Backup decryption failed: archive ciphertext or metadata has been tampered with."
        ) from exc
    return plaintext, manifest
