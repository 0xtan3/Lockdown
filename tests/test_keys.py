"""Tests for CSPRNG key generation, atomic 0600 keyfiles, and LDBK1 AES-256-GCM envelopes."""

from __future__ import annotations

import os
import stat
import tempfile
import unittest
from pathlib import Path

from lockdown.crypto.archive import LDBK_MAGIC, decrypt_bytes, encrypt_bytes
from lockdown.crypto.keyfile import (
    generate_key_bytes,
    generate_passphrase,
    read_keyfile_checked,
    write_keyfile_atomic,
)
from lockdown.errors import CryptoError


class TestKeys(unittest.TestCase):
    def test_generate_passphrase_and_key_bytes(self) -> None:
        p1 = generate_passphrase(40)
        p2 = generate_passphrase(40)
        self.assertEqual(len(p1), 40)
        self.assertNotEqual(p1, p2)
        self.assertFalse(any(ch.isspace() for ch in p1))

        with self.assertRaises(ValueError):
            generate_passphrase(8)

        raw = generate_key_bytes(64)
        self.assertEqual(len(raw), 64)
        with self.assertRaises(ValueError):
            generate_key_bytes(16)

    def test_atomic_keyfile_permissions_and_overwrite_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            kf = Path(tmp) / "keys" / "db.key"
            write_keyfile_atomic(kf, b"secret-one", overwrite=False)
            self.assertEqual(stat.S_IMODE(kf.stat().st_mode), 0o600)
            self.assertEqual(read_keyfile_checked(kf), b"secret-one")

            with self.assertRaises(CryptoError):
                write_keyfile_atomic(kf, b"secret-two", overwrite=False)

            write_keyfile_atomic(kf, b"secret-two", overwrite=True)
            self.assertEqual(read_keyfile_checked(kf), b"secret-two")
            self.assertEqual(stat.S_IMODE(kf.stat().st_mode), 0o600)

            os.chmod(kf, 0o644)
            with self.assertRaises(CryptoError):
                read_keyfile_checked(kf, enforce_permissions=True)
            self.assertEqual(read_keyfile_checked(kf, enforce_permissions=False), b"secret-two")

    def test_ldbk1_roundtrip_and_tamper_detection(self) -> None:
        manifest = {"instance": "pg-main", "engine": "postgresql", "sha256": "abc"}
        plaintext = b"CREATE TABLE secrets(id int);"
        pw = b"correct-horse-battery-staple"

        blob = encrypt_bytes(plaintext, pw, manifest=manifest)
        self.assertTrue(blob.startswith(LDBK_MAGIC))

        dec, dec_manifest = decrypt_bytes(blob, pw)
        self.assertEqual(dec, plaintext)
        self.assertEqual(dec_manifest, manifest)

        with self.assertRaises(CryptoError):
            decrypt_bytes(blob, b"wrong-passphrase")

        # Tamper with a ciphertext byte.
        tampered = bytearray(blob)
        tampered[-1] ^= 0xFF
        with self.assertRaises(CryptoError):
            decrypt_bytes(bytes(tampered), pw)

        # Tamper with manifest byte (protected as AAD).
        manifest_idx = blob.index(b"pg-main")
        tampered_hdr = bytearray(blob)
        tampered_hdr[manifest_idx] ^= 0x01
        with self.assertRaises(CryptoError):
            decrypt_bytes(bytes(tampered_hdr), pw)


if __name__ == "__main__":
    unittest.main()
