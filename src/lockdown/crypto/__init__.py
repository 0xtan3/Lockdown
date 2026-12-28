"""Cryptographic helpers, backup archive envelopes, and LUKS2 management."""

from lockdown.crypto.archive import (
    LDBK2_MAGIC,
    LDBK3_MAGIC,
    LDBK_MAGIC,
    cert_fingerprint_sha256,
    decrypt_bytes,
    decrypt_bytes_with_private_key,
    decrypt_file_stream,
    encrypt_bytes,
    encrypt_bytes_with_cert,
    encrypt_file_stream,
    generate_backup_certificate,
    is_private_key_encrypted,
)
from lockdown.crypto.keyfile import (
    generate_key_bytes,
    generate_passphrase,
    read_keyfile_checked,
    secure_unlink,
    write_keyfile_atomic,
)
from lockdown.crypto.luks import LuksManager, LuksStatus

__all__ = [
    "LDBK2_MAGIC",
    "LDBK_MAGIC",
    "LuksManager",
    "LuksStatus",
    "cert_fingerprint_sha256",
    "decrypt_bytes",
    "decrypt_bytes_with_private_key",
    "encrypt_bytes",
    "encrypt_bytes_with_cert",
    "generate_backup_certificate",
    "generate_key_bytes",
    "generate_passphrase",
    "is_private_key_encrypted",
    "read_keyfile_checked",
    "secure_unlink",
    "write_keyfile_atomic",
]
