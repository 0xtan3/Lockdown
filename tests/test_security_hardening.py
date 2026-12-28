"""Adversarial security, hardening, LDBK3 streaming AEAD, and fuzz tests."""

from __future__ import annotations

import os
import random
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fakes import FakeCommandRunner
from lockdown.config import (
    BackupConfig,
    InstanceConfig,
    ServiceConfig,
    VolumeConfig,
    audit_config_file,
    load_config,
)
from lockdown.crypto.archive import (
    LDBK3_MAGIC,
    decrypt_bytes,
    decrypt_bytes_with_private_key,
    decrypt_file_stream,
    encrypt_bytes,
    encrypt_bytes_with_cert,
    encrypt_file_stream,
    generate_backup_certificate,
)
from lockdown.crypto.keyfile import read_keyfile_checked, write_keyfile_atomic
from lockdown.errors import ConfigError, CryptoError
from lockdown.infra.backup import create_backup, restore_backup
from lockdown.infra.doctor import run_doctor
from lockdown.system import CommandResult


class TestSecurityHardening(unittest.TestCase):
    def test_keyfile_rejects_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            real_key = root / "real.key"
            write_keyfile_atomic(real_key, b"super-secret")
            link_key = root / "link.key"
            link_key.symlink_to(real_key)
            with self.assertRaises(CryptoError):
                read_keyfile_checked(link_key)

    def test_config_rejects_symlink_and_world_writable_when_root(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = root / "lockdown.yaml"
            cfg.write_text(
                "version: 2\n"
                "instances:\n"
                "  - name: pg\n"
                "    volume:\n"
                "      mode: loop\n"
                "      image_path: /var/lib/lockdown/pg.img\n"
                "      size: 64M\n"
                "      mount_point: /mnt/lockdown/pg\n"
                "    service:\n"
                "      engine: postgresql\n",
                encoding="utf-8",
            )
            os.chmod(cfg, 0o666)
            errs, warns = audit_config_file(cfg)
            self.assertTrue(any("writable" in e for e in errs))
            self.assertTrue(any("not root" in w for w in warns))

            with patch("lockdown.config.is_root", return_value=True):
                with self.assertRaises(ConfigError):
                    load_config(cfg)
                # Explicit override allows loading.
                loaded = load_config(cfg, allow_insecure_config=True)
                self.assertEqual(loaded.instances[0].name, "pg")

            link = root / "link.yaml"
            link.symlink_to(cfg)
            with patch("lockdown.config.is_root", return_value=True):
                with self.assertRaises(ConfigError):
                    load_config(link)

            checks = run_doctor(config_path=cfg)
            cfg_checks = [c for c in checks if c.name == "config file"]
            self.assertTrue(any(c.status == "fail" for c in cfg_checks))

    def test_ldbk3_multichunk_roundtrip_and_attacks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "dump.bin"
            # 3.5 chunks at chunk_size=1024 to test non-aligned multi-chunk framing.
            payload = os.urandom(3584)
            src.write_bytes(payload)

            enc = root / "dump.ldbk"
            dec = root / "dump.out"
            enc_size, src_sha, mode = encrypt_file_stream(
                src,
                enc,
                passphrase=b"strong-passphrase-abc",
                manifest={"engine": "postgresql", "note": "test"},
                chunk_size=1024,
                scrypt_n=2**14,
            )
            self.assertEqual(mode, "LDBK3-passphrase")
            self.assertTrue(enc.read_bytes().startswith(LDBK3_MAGIC))
            self.assertEqual(enc_size, enc.stat().st_size)

            manifest, dec_sha, dec_mode = decrypt_file_stream(
                enc, dec, passphrase=b"strong-passphrase-abc"
            )
            self.assertEqual(dec_mode, "LDBK3-passphrase")
            self.assertEqual(dec_sha, src_sha)
            self.assertEqual(dec.read_bytes(), payload)
            self.assertEqual(manifest["note"], "test")

            raw = bytearray(enc.read_bytes())

            # Attack 1: truncation (drop final 20 bytes)
            trunc = root / "trunc.ldbk"
            trunc.write_bytes(bytes(raw[:-20]))
            with self.assertRaises(CryptoError):
                decrypt_file_stream(trunc, root / "o1", passphrase=b"strong-passphrase-abc")

            # Attack 2: trailing garbage appended after final chunk
            trail = root / "trail.ldbk"
            trail.write_bytes(bytes(raw) + b"\x00")
            with self.assertRaises(CryptoError):
                decrypt_file_stream(trail, root / "o2", passphrase=b"strong-passphrase-abc")

            # Attack 3: bit flip in ciphertext
            flipped = root / "flip.ldbk"
            bad = bytearray(raw)
            bad[-5] ^= 0x01
            flipped.write_bytes(bytes(bad))
            with self.assertRaises(CryptoError):
                decrypt_file_stream(flipped, root / "o3", passphrase=b"strong-passphrase-abc")

            # Attack 4: swap chunk 0 and chunk 1 (chunk reordering attack)
            # Parse exact header end to locate chunk frames.
            hdr_fixed = len(LDBK3_MAGIC) + struct.calcsize(">BII16s8s")
            (wrapped_len,) = struct.unpack(">I", raw[hdr_fixed : hdr_fixed + 4])
            m_off = hdr_fixed + 4 + wrapped_len
            (m_len,) = struct.unpack(">I", raw[m_off : m_off + 4])
            c0_start = m_off + 4 + m_len
            c0_len, _ = struct.unpack(">IB", raw[c0_start : c0_start + 5])
            c1_start = c0_start + 5 + c0_len
            c1_len, _ = struct.unpack(">IB", raw[c1_start : c1_start + 5])
            c2_start = c1_start + 5 + c1_len
            reordered = (
                bytes(raw[:c0_start])
                + bytes(raw[c1_start:c2_start])
                + bytes(raw[c0_start:c1_start])
                + bytes(raw[c2_start:])
            )
            reord_path = root / "reord.ldbk"
            reord_path.write_bytes(reordered)
            with self.assertRaises(CryptoError):
                decrypt_file_stream(reord_path, root / "o4", passphrase=b"strong-passphrase-abc")

            # Attack 5: crafted huge scrypt_n in header (RAM DoS protection)
            dos_hdr = bytearray(raw)
            struct.pack_into(">I", dos_hdr, len(LDBK3_MAGIC) + 1, 2**28)
            dos_path = root / "dos.ldbk"
            dos_path.write_bytes(bytes(dos_hdr))
            with self.assertRaises(CryptoError):
                decrypt_file_stream(dos_path, root / "o5", passphrase=b"strong-passphrase-abc")

    def test_ldbk3_empty_file_and_cert_mode_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cert = root / "pub.pem"
            key = root / "priv.pem"
            generate_backup_certificate(cert, key, key_size=2048)

            empty = root / "empty.bin"
            empty.write_bytes(b"")
            enc = root / "empty.ldbk"
            dec = root / "empty.out"
            encrypt_file_stream(empty, enc, cert_pem=cert.read_bytes(), chunk_size=512)
            _m, _sha, mode = decrypt_file_stream(enc, dec, private_key_pem=key.read_bytes())
            self.assertEqual(mode, "LDBK3-cert")
            self.assertEqual(dec.read_bytes(), b"")

    def test_restore_remains_backward_compatible_with_ldbk1_and_ldbk2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cert = root / "pub.pem"
            key = root / "priv.pem"
            generate_backup_certificate(cert, key, key_size=2048)

            inst = InstanceConfig(
                name="pg-compat",
                volume=VolumeConfig(
                    mode="loop",
                    image_path=str(root / "pg.img"),
                    size="64M",
                    mount_point=str(root / "mnt"),
                ),
                service=ServiceConfig(engine="postgresql"),
                backup=BackupConfig(directory=str(root / "bk")),
            )
            payload = b"SELECT 'legacy';\n"
            import hashlib

            manifest = {
                "instance": "pg-compat",
                "engine": "postgresql",
                "format": "pg_dumpall-sql",
                "sha256": hashlib.sha256(payload).hexdigest(),
            }
            v1_path = root / "old_v1.ldbk"
            v1_path.write_bytes(encrypt_bytes(payload, b"pw-legacy", manifest=manifest))
            v2_path = root / "old_v2.ldbk"
            v2_path.write_bytes(encrypt_bytes_with_cert(payload, cert.read_bytes(), manifest=manifest))

            seen: list[bytes] = []

            def handler(argv: list[str], inp: bytes | None) -> CommandResult:
                if "psql" in argv and inp is not None:
                    seen.append(inp)
                return CommandResult(command=tuple(argv), returncode=0)

            runner = FakeCommandRunner(handler=handler)
            r1 = restore_backup(inst, v1_path, b"pw-legacy", runner)
            r2 = restore_backup(inst, v2_path, None, runner, private_key_path=key)
            self.assertEqual(r1.encryption_mode, "LDBK1")
            self.assertEqual(r2.encryption_mode, "LDBK2")
            self.assertEqual(seen, [payload, payload])

    def test_streaming_backup_uses_stdout_and_stdin_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            inst = InstanceConfig(
                name="pg-stream",
                volume=VolumeConfig(
                    mode="loop",
                    image_path=str(root / "pg.img"),
                    size="64M",
                    mount_point=str(root / "mnt"),
                ),
                service=ServiceConfig(engine="postgresql"),
                backup=BackupConfig(directory=str(root / "bk")),
            )
            seen: list[bytes] = []

            def handler(argv: list[str], inp: bytes | None) -> CommandResult:
                if "pg_dumpall" in argv:
                    return CommandResult(command=tuple(argv), returncode=0, stdout="SELECT 123;\n")
                if "psql" in argv and inp is not None:
                    seen.append(inp)
                return CommandResult(command=tuple(argv), returncode=0)

            runner = FakeCommandRunner(handler=handler)
            bres = create_backup(inst, b"stream-pw-123", runner)
            self.assertEqual(bres.encryption_mode, "LDBK3-passphrase")
            rres = restore_backup(inst, bres.archive_path, b"stream-pw-123", runner)
            self.assertEqual(rres.encryption_mode, "LDBK3-passphrase")
            self.assertEqual(seen, [b"SELECT 123;\n"])

    def test_fuzz_random_and_truncated_archives_only_raise_crypto_error(self) -> None:
        rng = random.Random(1337)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cert = root / "pub.pem"
            key = root / "priv.pem"
            generate_backup_certificate(cert, key, key_size=2048)
            priv_pem = key.read_bytes()

            for i in range(40):
                prefix = rng.choice([b"LDBK1", b"LDBK2", b"LDBK3", b"NOPE!"])
                noise = rng.randbytes(rng.randint(0, 128))
                blob = prefix + noise
                with self.assertRaises(CryptoError):
                    decrypt_bytes(blob, b"pw")
                with self.assertRaises(CryptoError):
                    decrypt_bytes_with_private_key(blob, priv_pem)
                fpath = root / f"fuzz_{i}.ldbk"
                fpath.write_bytes(blob)
                with self.assertRaises(CryptoError):
                    decrypt_file_stream(fpath, root / f"out_{i}", passphrase=b"pw", private_key_pem=priv_pem)


if __name__ == "__main__":
    unittest.main()
