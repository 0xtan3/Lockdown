"""Tests for X.509 certificate generation and asymmetric LDBK2 backup encryption."""

from __future__ import annotations

import datetime as dt
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from click.testing import CliRunner
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID
from fakes import FakeCommandRunner
from lockdown.cli import cli
from lockdown.config import (
    BackupConfig,
    InstanceConfig,
    LockdownConfig,
    ServiceConfig,
    VolumeConfig,
)
from lockdown.crypto.keys import (
    LDBK2_MAGIC,
    decrypt_bytes_with_private_key,
    encrypt_bytes_with_cert,
    generate_backup_certificate,
    is_private_key_encrypted,
)
from lockdown.errors import BackupError, CryptoError
from lockdown.infra.backup import create_backup, restore_backup
from lockdown.infra.doctor import run_doctor
from lockdown.system import CommandResult


def _make_expired_rsa_cert() -> tuple[bytes, bytes]:
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = dt.datetime.now(dt.UTC)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "expired-backup")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(priv.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=10))
        .not_valid_after(now - dt.timedelta(days=1))
        .sign(priv, hashes.SHA256())
    )
    return (
        cert.public_bytes(serialization.Encoding.PEM),
        priv.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
    )


class TestCertBackup(unittest.TestCase):
    def test_generate_cert_permissions_and_overwrite_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cert = Path(tmp) / "pub.pem"
            key = Path(tmp) / "priv.pem"
            fp = generate_backup_certificate(
                cert,
                key,
                common_name="test-db",
                days=365,
                key_size=2048,
                key_passphrase=b"key-pw-123",
            )
            self.assertEqual(len(fp), 64)
            self.assertEqual(stat.S_IMODE(key.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(cert.stat().st_mode), 0o644)
            self.assertTrue(is_private_key_encrypted(key.read_bytes()))

            with self.assertRaises(CryptoError):
                generate_backup_certificate(cert, key, key_size=2048)

            with self.assertRaises(CryptoError):
                generate_backup_certificate(
                    Path(tmp) / "small.pem",
                    Path(tmp) / "small-key.pem",
                    key_size=1024,
                )

    def test_ldbk2_roundtrip_tamper_wrong_key_and_ec_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cert1 = Path(tmp) / "pub1.pem"
            key1 = Path(tmp) / "priv1.pem"
            cert2 = Path(tmp) / "pub2.pem"
            key2 = Path(tmp) / "priv2.pem"
            generate_backup_certificate(cert1, key1, key_size=2048, key_passphrase=b"pw1")
            generate_backup_certificate(cert2, key2, key_size=2048)

            manifest = {"instance": "pg-main", "engine": "postgresql", "sha256": "deadbeef"}
            plaintext = b"CREATE TABLE vaulted(id int);"
            blob = encrypt_bytes_with_cert(plaintext, cert1.read_bytes(), manifest=manifest)
            self.assertTrue(blob.startswith(LDBK2_MAGIC))

            # Decrypt succeeds with matching encrypted private key + passphrase.
            dec, dec_manifest = decrypt_bytes_with_private_key(blob, key1.read_bytes(), password=b"pw1")
            self.assertEqual(dec, plaintext)
            self.assertEqual(dec_manifest["instance"], "pg-main")
            self.assertIn("cert_fingerprint_sha256", dec_manifest)

            # Wrong private key or wrong passphrase fails.
            with self.assertRaises(CryptoError):
                decrypt_bytes_with_private_key(blob, key2.read_bytes())
            with self.assertRaises(CryptoError):
                decrypt_bytes_with_private_key(blob, key1.read_bytes(), password=b"wrong")
            with self.assertRaises(CryptoError):
                decrypt_bytes_with_private_key(blob, key1.read_bytes(), password=None)

            # Tampering with ciphertext fails GCM authentication.
            tampered = bytearray(blob)
            tampered[-1] ^= 0xFF
            with self.assertRaises(CryptoError):
                decrypt_bytes_with_private_key(bytes(tampered), key1.read_bytes(), password=b"pw1")

            # Tampering with manifest (AAD) fails GCM authentication.
            idx = blob.index(b"pg-main")
            tampered_hdr = bytearray(blob)
            tampered_hdr[idx] ^= 0x01
            with self.assertRaises(CryptoError):
                decrypt_bytes_with_private_key(bytes(tampered_hdr), key1.read_bytes(), password=b"pw1")

            # Non-RSA (EC) certificate is rejected cleanly.
            ec_priv = ec.generate_private_key(ec.SECP256R1())
            now = dt.datetime.now(dt.UTC)
            name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ec-cert")])
            ec_cert = (
                x509.CertificateBuilder()
                .subject_name(name)
                .issuer_name(name)
                .public_key(ec_priv.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - dt.timedelta(minutes=1))
                .not_valid_after(now + dt.timedelta(days=1))
                .sign(ec_priv, hashes.SHA256())
            )
            with self.assertRaises(CryptoError):
                encrypt_bytes_with_cert(plaintext, ec_cert.public_bytes(serialization.Encoding.PEM))

    def test_expired_cert_blocks_encrypt_but_allows_restore(self) -> None:
        cert_pem, key_pem = _make_expired_rsa_cert()
        with self.assertRaises(CryptoError):
            encrypt_bytes_with_cert(b"data", cert_pem, check_validity=True)

        blob = encrypt_bytes_with_cert(b"old-backup", cert_pem, check_validity=False)
        dec, _ = decrypt_bytes_with_private_key(blob, key_pem)
        self.assertEqual(dec, b"old-backup")

    def test_backup_and_restore_end_to_end_ldbk2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cert = root / "pub.pem"
            key = root / "priv.pem"
            generate_backup_certificate(cert, key, key_size=2048, key_passphrase=b"restore-pw")

            inst = InstanceConfig(
                name="pg-cert",
                volume=VolumeConfig(
                    mode="loop",
                    image_path=str(root / "pg.img"),
                    size="64M",
                    mount_point=str(root / "mnt"),
                ),
                service=ServiceConfig(engine="postgresql"),
                backup=BackupConfig(
                    directory=str(root / "backups"),
                    public_cert_path=str(cert),
                ),
            )
            restored: list[bytes] = []

            def handler(argv: list[str], inp: bytes | None) -> CommandResult:
                if "pg_dumpall" in argv:
                    return CommandResult(command=tuple(argv), returncode=0, stdout="SELECT 7;\n")
                if "psql" in argv and inp is not None:
                    restored.append(inp)
                return CommandResult(command=tuple(argv), returncode=0)

            runner = FakeCommandRunner(handler=handler)
            bres = create_backup(inst, passphrase=None, runner=runner)
            self.assertEqual(bres.encryption_mode, "LDBK2")
            self.assertTrue(bres.archive_path.read_bytes().startswith(LDBK2_MAGIC))

            # Restoring without private key fails loudly with guidance.
            with self.assertRaises(BackupError):
                restore_backup(inst, bres.archive_path, passphrase=None, runner=runner)

            rres = restore_backup(
                inst,
                bres.archive_path,
                passphrase=None,
                runner=runner,
                private_key_path=key,
                private_key_password=b"restore-pw",
            )
            self.assertEqual(rres.encryption_mode, "LDBK2")
            self.assertEqual(rres.sha256, bres.sha256)
            self.assertEqual(restored, [b"SELECT 7;\n"])

    def test_doctor_audits_backup_cert_and_warns_on_local_private_key(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cert = root / "pub.pem"
            key = root / "priv.pem"
            generate_backup_certificate(cert, key, key_size=2048)

            cfg = LockdownConfig(
                instances=[
                    InstanceConfig(
                        name="pg-audit",
                        volume=VolumeConfig(
                            mode="loop",
                            image_path=str(root / "pg.img"),
                            size="64M",
                            mount_point=str(root / "mnt"),
                        ),
                        service=ServiceConfig(engine="postgresql"),
                        backup=BackupConfig(
                            directory=str(root / "backups"),
                            public_cert_path=str(cert),
                            private_key_path=str(key),
                        ),
                    )
                ]
            )
            results = run_doctor(FakeCommandRunner(), cfg)
            cert_check = next(r for r in results if r.name == "backup cert (pg-audit)")
            key_check = next(r for r in results if r.name == "backup key (pg-audit)")
            self.assertEqual(cert_check.status, "ok")
            self.assertEqual(key_check.status, "warn")

    def test_cli_generate_cert_command(self) -> None:
        runner = CliRunner()
        with tempfile.TemporaryDirectory() as tmp:
            cert = Path(tmp) / "c.pem"
            key = Path(tmp) / "k.pem"
            with patch("getpass.getpass", side_effect=["pw-abc", "pw-abc"]):
                res = runner.invoke(
                    cli,
                    [
                        "generate-cert",
                        "--cert",
                        str(cert),
                        "--key",
                        str(key),
                        "--key-size",
                        "2048",
                    ],
                )
            self.assertEqual(res.exit_code, 0, res.output)
            self.assertTrue(cert.is_file())
            self.assertTrue(key.is_file())
            self.assertIn("OFF-HOST", res.output)


if __name__ == "__main__":
    unittest.main()
