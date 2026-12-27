"""CSPRNG key generation, strict keyfile I/O, and AES-256-GCM envelope encryption."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import secrets
import stat
import string
import struct
import tempfile
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.x509.oid import NameOID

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
_HEADER_LEN_FMT = ">I"
_HEADER_LEN_SIZE = struct.calcsize(_HEADER_LEN_FMT)

# Strong printable alphabet excluding whitespace/control chars for clean stdin/copy handling.
_PASSPHRASE_ALPHABET = string.ascii_letters + string.digits + "!@#$%^&*()-_=+[]{}.,:;?~"


def generate_passphrase(length: int = 40) -> str:
    """Generate a high-entropy passphrase using Python's CSPRNG (`secrets`)."""
    if length < 16:
        raise ValueError("Passphrase length must be at least 16 characters.")
    return "".join(secrets.choice(_PASSPHRASE_ALPHABET) for _ in range(length))


def generate_key_bytes(num_bytes: int = 64) -> bytes:
    """Generate raw cryptographically strong key bytes."""
    if num_bytes < 32:
        raise ValueError("Key size must be at least 32 bytes.")
    return secrets.token_bytes(num_bytes)


def write_keyfile_atomic(path: Path, data: bytes, *, overwrite: bool = False) -> None:
    """Write key material atomically with strict 0600 permissions."""
    if not data:
        raise CryptoError("Refusing to write empty key material.")
    path.parent.mkdir(parents=True, exist_ok=True)

    if not overwrite and path.exists():
        raise CryptoError(f"Keyfile already exists and overwrite is disabled: {path}")

    if not overwrite:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        try:
            fd = os.open(path, flags, 0o600)
        except FileExistsError as exc:
            raise CryptoError(f"Keyfile already exists: {path}") from exc
        try:
            os.fchmod(fd, 0o600)
            os.write(fd, data)
            os.fsync(fd)
        except Exception:
            os.close(fd)
            path.unlink(missing_ok=True)
            raise
        os.close(fd)
        return

    fd, tmp_name = tempfile.mkstemp(prefix=".lockdown-key-", dir=path.parent)
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, data)
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp_path, path)
    except Exception:
        if fd >= 0:
            os.close(fd)
        tmp_path.unlink(missing_ok=True)
        raise


def read_keyfile_checked(path: Path, *, enforce_permissions: bool = True) -> bytes:
    """Read keyfile contents after enforcing strict non-group/non-world permissions."""
    if not path.is_file():
        raise CryptoError(f"Keyfile not found: {path}")
    st = path.stat()
    mode = stat.S_IMODE(st.st_mode)
    if enforce_permissions and (mode & 0o077) != 0:
        raise CryptoError(
            f"Insecure permissions ({oct(mode)}) on keyfile {path}. "
            "Run `chmod 600` to restrict access to owner only."
        )
    data = path.read_bytes()
    if not data:
        raise CryptoError(f"Keyfile is empty: {path}")
    return data


def _derive_aes_key(passphrase: bytes, salt: bytes) -> bytes:
    kdf = Scrypt(salt=salt, length=_KEY_LEN, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P)
    return kdf.derive(passphrase)


def encrypt_bytes(
    plaintext: bytes,
    passphrase: bytes,
    *,
    manifest: dict[str, Any] | None = None,
) -> bytes:
    """Encrypt bytes into the authenticated LDBK1 envelope format (scrypt + AES-256-GCM)."""
    if not passphrase:
        raise CryptoError("Backup encryption passphrase cannot be empty.")

    salt = secrets.token_bytes(_SALT_LEN)
    nonce = secrets.token_bytes(_NONCE_LEN)
    manifest_bytes = json.dumps(manifest or {}, sort_keys=True, separators=(",", ":")).encode("utf-8")
    header = (
        LDBK_MAGIC
        + salt
        + nonce
        + struct.pack(_HEADER_LEN_FMT, len(manifest_bytes))
        + manifest_bytes
    )

    key = _derive_aes_key(passphrase, salt)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, header)
    return header + ciphertext


def decrypt_bytes(blob: bytes, passphrase: bytes) -> tuple[bytes, dict[str, Any]]:
    """Decrypt and authenticate an LDBK1 envelope, returning (plaintext, manifest)."""
    if not passphrase:
        raise CryptoError("Backup decryption passphrase cannot be empty.")

    fixed_len = len(LDBK_MAGIC) + _SALT_LEN + _NONCE_LEN + _HEADER_LEN_SIZE
    if len(blob) < fixed_len or not blob.startswith(LDBK_MAGIC):
        raise CryptoError("Invalid backup archive format (missing LDBK1 header).")

    offset = len(LDBK_MAGIC)
    salt = blob[offset : offset + _SALT_LEN]
    offset += _SALT_LEN
    nonce = blob[offset : offset + _NONCE_LEN]
    offset += _NONCE_LEN
    (manifest_len,) = struct.unpack(_HEADER_LEN_FMT, blob[offset : offset + _HEADER_LEN_SIZE])
    offset += _HEADER_LEN_SIZE

    if offset + manifest_len >= len(blob):
        raise CryptoError("Corrupted backup archive (invalid manifest length).")

    manifest_bytes = blob[offset : offset + manifest_len]
    offset += manifest_len
    header = blob[:offset]
    ciphertext = blob[offset:]

    key = _derive_aes_key(passphrase, salt)
    try:
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, header)
    except InvalidTag as exc:
        raise CryptoError(
            "Backup decryption failed: wrong passphrase or archive has been tampered with."
        ) from exc

    try:
        manifest = json.loads(manifest_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CryptoError("Corrupted backup manifest metadata.") from exc
    if not isinstance(manifest, dict):
        raise CryptoError("Backup manifest metadata must be a JSON object.")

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
                f"Backup certificate is not valid yet (valid from {cert.not_valid_before_utc.isoformat()})."
            )
        if now > cert.not_valid_after_utc:
            raise CryptoError(
                f"Backup certificate expired on {cert.not_valid_after_utc.isoformat()}. "
                "Generate a new certificate before creating backups."
            )

    pub_key = cert.public_key()
    if not isinstance(pub_key, rsa.RSAPublicKey):
        raise CryptoError(
            "Backup certificate must contain an RSA public key (RSA-2048 or RSA-4096)."
        )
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
        raise CryptoError(f"Failed to load PEM private key (wrong passphrase or invalid key): {exc}") from exc
    if not isinstance(priv, rsa.RSAPrivateKey):
        raise CryptoError("Backup decryption requires an RSA private key.")
    return priv


def cert_fingerprint_sha256(cert_pem: bytes) -> str:
    """Return the hex SHA-256 fingerprint of a PEM X.509 certificate."""
    cert = x509.load_pem_x509_certificate(cert_pem)
    return cert.fingerprint(hashes.SHA256()).hex()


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
    """Generate a free self-signed RSA X.509 certificate and private key; return SHA-256 fingerprint."""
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
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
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
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(private_key.public_key()), critical=False)
        .sign(private_key, hashes.SHA256())
    )

    encryption_alg: serialization.KeySerializationEncryption = (
        serialization.BestAvailableEncryption(key_passphrase)
        if key_passphrase
        else serialization.NoEncryption()
    )
    key_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=encryption_alg,
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)

    write_keyfile_atomic(key_path, key_pem, overwrite=overwrite)
    cert_path.parent.mkdir(parents=True, exist_ok=True)
    cert_path.write_bytes(cert_pem)
    os.chmod(cert_path, 0o644)
    return hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()


def encrypt_bytes_with_cert(
    plaintext: bytes,
    cert_pem: bytes,
    *,
    manifest: dict[str, Any] | None = None,
    check_validity: bool = True,
) -> bytes:
    """Encrypt bytes into the asymmetric LDBK2 envelope (RSA-OAEP-SHA256 + AES-256-GCM)."""
    cert, pub_key = _load_rsa_public_key_from_cert(cert_pem, check_validity=check_validity)
    dek = secrets.token_bytes(_KEY_LEN)
    nonce = secrets.token_bytes(_NONCE_LEN)
    wrapped_dek = pub_key.encrypt(
        dek,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

    enriched_manifest = dict(manifest or {})
    enriched_manifest.setdefault("cert_fingerprint_sha256", cert.fingerprint(hashes.SHA256()).hex())
    manifest_bytes = json.dumps(enriched_manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")
    header = (
        LDBK2_MAGIC
        + nonce
        + struct.pack(_HEADER_LEN_FMT, len(wrapped_dek))
        + wrapped_dek
        + struct.pack(_HEADER_LEN_FMT, len(manifest_bytes))
        + manifest_bytes
    )
    ciphertext = AESGCM(dek).encrypt(nonce, plaintext, header)
    return header + ciphertext


def decrypt_bytes_with_private_key(
    blob: bytes,
    private_key_pem: bytes,
    *,
    password: bytes | None = None,
) -> tuple[bytes, dict[str, Any]]:
    """Decrypt and authenticate an LDBK2 envelope using the matching RSA private key."""
    min_fixed = len(LDBK2_MAGIC) + _NONCE_LEN + _HEADER_LEN_SIZE
    if len(blob) < min_fixed or not blob.startswith(LDBK2_MAGIC):
        raise CryptoError("Invalid backup archive format (missing LDBK2 header).")

    offset = len(LDBK2_MAGIC)
    nonce = blob[offset : offset + _NONCE_LEN]
    offset += _NONCE_LEN
    (wrapped_len,) = struct.unpack(_HEADER_LEN_FMT, blob[offset : offset + _HEADER_LEN_SIZE])
    offset += _HEADER_LEN_SIZE
    if wrapped_len == 0 or offset + wrapped_len + _HEADER_LEN_SIZE >= len(blob):
        raise CryptoError("Corrupted backup archive (invalid wrapped key length).")

    wrapped_dek = blob[offset : offset + wrapped_len]
    offset += wrapped_len
    (manifest_len,) = struct.unpack(_HEADER_LEN_FMT, blob[offset : offset + _HEADER_LEN_SIZE])
    offset += _HEADER_LEN_SIZE
    if offset + manifest_len >= len(blob):
        raise CryptoError("Corrupted backup archive (invalid manifest length).")

    manifest_bytes = blob[offset : offset + manifest_len]
    offset += manifest_len
    header = blob[:offset]
    ciphertext = blob[offset:]

    priv_key = _load_rsa_private_key(private_key_pem, password=password)
    try:
        dek = priv_key.decrypt(
            wrapped_dek,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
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

    try:
        manifest = json.loads(manifest_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CryptoError("Corrupted backup manifest metadata.") from exc
    if not isinstance(manifest, dict):
        raise CryptoError("Backup manifest metadata must be a JSON object.")

    return plaintext, manifest


def is_private_key_encrypted(private_key_pem: bytes) -> bool:
    """Return True if a PEM private key appears to be passphrase-encrypted."""
    return b"ENCRYPTED PRIVATE KEY" in private_key_pem or b"Proc-Type: 4,ENCRYPTED" in private_key_pem
