"""Authenticated backup envelope formats (LDBK1 passphrase, LDBK2 X.509 RSA-OAEP)."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import secrets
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

from lockdown.crypto.keyfile import write_keyfile_atomic
from lockdown.errors import CryptoError

LDBK_MAGIC = b"LDBK1"
LDBK2_MAGIC = b"LDBK2"
LDBK3_MAGIC = b"LDBK3"
LDBK3_MODE_PASSPHRASE = 0x01
LDBK3_MODE_CERT = 0x02
DEFAULT_CHUNK_SIZE = 4 * 1024 * 1024  # 4 MiB chunks
_MAX_CHUNK_SIZE = 64 * 1024 * 1024
_GCM_TAG_LEN = 16
_NONCE_PREFIX_LEN = 8
_SALT_LEN = 16
_NONCE_LEN = 12
_KEY_LEN = 32
_MIN_RSA_BITS = 2048
_SCRYPT_N = 2**15  # legacy LDBK1 default
_SCRYPT_N_V3 = 2**17  # 128 MiB memory-hard default for LDBK3
_SCRYPT_MIN_LOG2 = 14
_SCRYPT_MAX_LOG2 = 20  # reject crafted headers attempting >1 GiB scrypt RAM DoS
_SCRYPT_R = 8
_SCRYPT_P = 1
_LEN_FMT = ">I"
_LEN_SIZE = struct.calcsize(_LEN_FMT)
_CHUNK_HDR_FMT = ">IB"
_CHUNK_HDR_SIZE = struct.calcsize(_CHUNK_HDR_FMT)
_V3_FIXED_HDR_FMT = ">BII16s8s"
_V3_FIXED_HDR_SIZE = struct.calcsize(_V3_FIXED_HDR_FMT)


def _derive_aes_key(passphrase: bytes, salt: bytes, *, n: int = _SCRYPT_N) -> bytes:
    if n <= 0 or (n & (n - 1)) != 0:
        raise CryptoError("Invalid scrypt work factor (must be a power of 2).")
    log2_n = n.bit_length() - 1
    if not (_SCRYPT_MIN_LOG2 <= log2_n <= _SCRYPT_MAX_LOG2):
        raise CryptoError(f"Refusing unsafe scrypt work factor: n=2^{log2_n}.")
    return Scrypt(salt=salt, length=_KEY_LEN, n=n, r=_SCRYPT_R, p=_SCRYPT_P).derive(passphrase)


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


def _read_exact(fh: Any, num_bytes: int, *, allow_eof: bool = False) -> bytes:
    buf = fh.read(num_bytes)
    if allow_eof and not buf:
        return b""
    if len(buf) != num_bytes:
        raise CryptoError("Corrupted or truncated backup archive.")
    return buf


def _chunk_nonce(prefix: bytes, index: int) -> bytes:
    return prefix + struct.pack(">I", index)


def _chunk_aad(header_hash: bytes, index: int, is_final: int) -> bytes:
    return header_hash + struct.pack(_CHUNK_HDR_FMT, index, is_final)


def _write_file_stream_atomic_target(dest_path: Path) -> tuple[int, Path]:
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".lockdown-arc-", dir=dest_path.parent)
    os.fchmod(fd, 0o600)
    return fd, Path(tmp_name)


def encrypt_file_stream(
    src_path: Path,
    dest_path: Path,
    *,
    passphrase: bytes | None = None,
    cert_pem: bytes | None = None,
    manifest: dict[str, Any] | None = None,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    scrypt_n: int = _SCRYPT_N_V3,
    check_cert_validity: bool = True,
) -> tuple[int, str, str]:
    """Stream-encrypt src_path into an LDBK3 chunked AEAD file at dest_path.

    Returns (encrypted_size_bytes, plaintext_sha256_hex, encryption_label).
    """
    if (passphrase is None) == (cert_pem is None):
        raise CryptoError("Provide exactly one of passphrase or cert_pem.")
    if not (1 <= chunk_size <= _MAX_CHUNK_SIZE):
        raise CryptoError(f"chunk_size must be between 1 and {_MAX_CHUNK_SIZE} bytes.")

    enriched = dict(manifest or {})
    nonce_prefix = secrets.token_bytes(_NONCE_PREFIX_LEN)
    if cert_pem is not None:
        cert, pub_key = _load_rsa_public_key_from_cert(cert_pem, check_validity=check_cert_validity)
        mode = LDBK3_MODE_CERT
        dek = secrets.token_bytes(_KEY_LEN)
        wrapped_dek = pub_key.encrypt(dek, _oaep_sha256())
        salt = b"\x00" * _SALT_LEN
        kdf_n = 0
        enriched.setdefault("cert_fingerprint_sha256", cert.fingerprint(hashes.SHA256()).hex())
        label = "LDBK3-cert"
    else:
        assert passphrase is not None
        if not passphrase:
            raise CryptoError("Backup encryption passphrase cannot be empty.")
        mode = LDBK3_MODE_PASSPHRASE
        salt = secrets.token_bytes(_SALT_LEN)
        dek = _derive_aes_key(passphrase, salt, n=scrypt_n)
        wrapped_dek = b""
        kdf_n = scrypt_n
        label = "LDBK3-passphrase"

    header = (
        LDBK3_MAGIC
        + struct.pack(_V3_FIXED_HDR_FMT, mode, kdf_n, chunk_size, salt, nonce_prefix)
        + struct.pack(_LEN_FMT, len(wrapped_dek))
        + wrapped_dek
        + _pack_manifest(enriched)
    )
    header_hash = hashlib.sha256(header).digest()
    aead = AESGCM(dek)
    sha = hashlib.sha256()

    fd, tmp_path = _write_file_stream_atomic_target(dest_path)
    total_written = 0
    try:
        with os.fdopen(fd, "wb") as out_fh, open(src_path, "rb") as in_fh:
            fd = -1
            out_fh.write(header)
            total_written += len(header)

            idx = 0
            pending = in_fh.read(chunk_size)
            while True:
                nxt = in_fh.read(chunk_size)
                is_final = 1 if not nxt else 0
                if pending:
                    sha.update(pending)
                ct = aead.encrypt(
                    _chunk_nonce(nonce_prefix, idx),
                    pending,
                    _chunk_aad(header_hash, idx, is_final),
                )
                frame_hdr = struct.pack(_CHUNK_HDR_FMT, len(ct), is_final)
                out_fh.write(frame_hdr)
                out_fh.write(ct)
                total_written += len(frame_hdr) + len(ct)
                idx += 1
                if is_final:
                    break
                pending = nxt
            out_fh.flush()
            os.fsync(out_fh.fileno())
        os.replace(tmp_path, dest_path)
    except Exception:
        if fd >= 0:
            os.close(fd)
        tmp_path.unlink(missing_ok=True)
        raise

    return total_written, sha.hexdigest(), label


def decrypt_file_stream(
    src_path: Path,
    dest_path: Path,
    *,
    passphrase: bytes | None = None,
    private_key_pem: bytes | None = None,
    private_key_password: bytes | None = None,
) -> tuple[dict[str, Any], str, str]:
    """Stream-decrypt and authenticate an LDBK3 archive directly into dest_path.

    Returns (manifest, plaintext_sha256_hex, encryption_label).
    """
    sha = hashlib.sha256()
    with open(src_path, "rb") as in_fh:
        magic = _read_exact(in_fh, len(LDBK3_MAGIC))
        if magic != LDBK3_MAGIC:
            raise CryptoError("Invalid backup archive format (missing LDBK3 header).")

        fixed_raw = _read_exact(in_fh, _V3_FIXED_HDR_SIZE)
        mode, kdf_n, chunk_size, salt, nonce_prefix = struct.unpack(_V3_FIXED_HDR_FMT, fixed_raw)
        if not (1 <= chunk_size <= _MAX_CHUNK_SIZE):
            raise CryptoError("Corrupted backup archive (invalid chunk size).")

        wrapped_len_raw = _read_exact(in_fh, _LEN_SIZE)
        (wrapped_len,) = struct.unpack(_LEN_FMT, wrapped_len_raw)
        if wrapped_len > 4096:
            raise CryptoError("Corrupted backup archive (invalid wrapped key length).")
        wrapped_dek = _read_exact(in_fh, wrapped_len) if wrapped_len else b""

        manifest_len_raw = _read_exact(in_fh, _LEN_SIZE)
        (manifest_len,) = struct.unpack(_LEN_FMT, manifest_len_raw)
        if manifest_len > 1024 * 1024:
            raise CryptoError("Corrupted backup archive (manifest exceeds 1 MiB limit).")
        manifest_raw = _read_exact(in_fh, manifest_len)
        try:
            manifest = json.loads(manifest_raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise CryptoError("Corrupted backup manifest metadata.") from exc
        if not isinstance(manifest, dict):
            raise CryptoError("Backup manifest metadata must be a JSON object.")

        header = (
            magic
            + fixed_raw
            + wrapped_len_raw
            + wrapped_dek
            + manifest_len_raw
            + manifest_raw
        )
        header_hash = hashlib.sha256(header).digest()

        if mode == LDBK3_MODE_CERT:
            if not private_key_pem:
                raise CryptoError(
                    "Archive is certificate-encrypted (LDBK3). Supply --private-key or set backup.private_key_path."
                )
            priv_key = _load_rsa_private_key(private_key_pem, password=private_key_password)
            try:
                dek = priv_key.decrypt(wrapped_dek, _oaep_sha256())
            except ValueError as exc:
                raise CryptoError(
                    "Backup decryption failed: private key does not match the backup certificate "
                    "or wrapped key was tampered with."
                ) from exc
            if len(dek) != _KEY_LEN:
                raise CryptoError("Corrupted backup archive (unexpected DEK size).")
            label = "LDBK3-cert"
        elif mode == LDBK3_MODE_PASSPHRASE:
            if not passphrase:
                raise CryptoError("Archive is passphrase-encrypted (LDBK3). Provide a backup passphrase.")
            dek = _derive_aes_key(passphrase, salt, n=kdf_n)
            label = "LDBK3-passphrase"
        else:
            raise CryptoError(f"Unsupported LDBK3 encryption mode: {mode}.")

        aead = AESGCM(dek)
        fd, tmp_path = _write_file_stream_atomic_target(dest_path)
        try:
            with os.fdopen(fd, "wb") as out_fh:
                fd = -1
                idx = 0
                saw_final = False
                while True:
                    hdr = _read_exact(in_fh, _CHUNK_HDR_SIZE, allow_eof=True)
                    if not hdr:
                        break
                    ct_len, is_final = struct.unpack(_CHUNK_HDR_FMT, hdr)
                    if is_final not in (0, 1):
                        raise CryptoError("Corrupted backup archive (invalid chunk flag).")
                    if ct_len < _GCM_TAG_LEN or ct_len > chunk_size + _GCM_TAG_LEN:
                        raise CryptoError("Corrupted backup archive (invalid chunk length).")
                    ct = _read_exact(in_fh, ct_len)
                    try:
                        pt = aead.decrypt(
                            _chunk_nonce(nonce_prefix, idx),
                            ct,
                            _chunk_aad(header_hash, idx, is_final),
                        )
                    except InvalidTag as exc:
                        raise CryptoError(
                            "Backup decryption failed: wrong key/passphrase or archive was tampered with/reordered."
                        ) from exc
                    if pt:
                        sha.update(pt)
                        out_fh.write(pt)
                    idx += 1
                    if is_final == 1:
                        saw_final = True
                        if in_fh.read(1):
                            raise CryptoError("Corrupted backup archive (trailing bytes after final chunk).")
                        break
                if not saw_final:
                    raise CryptoError("Corrupted or truncated backup archive (missing final chunk).")
                out_fh.flush()
                os.fsync(out_fh.fileno())
            os.replace(tmp_path, dest_path)
        except Exception:
            if fd >= 0:
                os.close(fd)
            tmp_path.unlink(missing_ok=True)
            raise

    return manifest, sha.hexdigest(), label
