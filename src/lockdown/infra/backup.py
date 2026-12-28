"""Consistent logical dumps encrypted with streaming LDBK3 AEAD (plus LDBK1/LDBK2 restore)."""

from __future__ import annotations

import hashlib
import os
import tempfile
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from lockdown.config import BackupConfig, InstanceConfig
from lockdown.crypto.archive import (
    LDBK2_MAGIC,
    LDBK3_MAGIC,
    LDBK_MAGIC,
    decrypt_bytes,
    decrypt_bytes_with_private_key,
    decrypt_file_stream,
    encrypt_file_stream,
)
from lockdown.crypto.keyfile import secure_unlink, write_keyfile_atomic
from lockdown.engines.base import DatabaseEngine
from lockdown.engines.registry import get_engine
from lockdown.errors import BackupError, CryptoError
from lockdown.system import CommandRunner


@dataclass(frozen=True)
class BackupResult:
    archive_path: Path
    sha256: str
    size_bytes: int
    format_name: str
    encryption_mode: str = "LDBK3-passphrase"
    uploaded_to: str | None = None
    pruned_files: tuple[Path, ...] = ()


@dataclass(frozen=True)
class RestoreResult:
    archive_path: Path
    engine: str
    sha256: str
    format_name: str
    encryption_mode: str = "LDBK3-passphrase"


def _prune_old_backups(backup_dir: Path, instance_name: str, keep: int) -> tuple[Path, ...]:
    if not backup_dir.is_dir():
        return ()
    candidates = sorted(backup_dir.glob(f"{instance_name}-*.ldbk"), key=lambda p: p.name)
    if len(candidates) <= keep:
        return ()
    removed: list[Path] = []
    for old_file in candidates[: len(candidates) - keep]:
        old_file.unlink(missing_ok=True)
        removed.append(old_file)
    return tuple(removed)


def _upload_scp(archive_path: Path, cfg: BackupConfig, runner: CommandRunner) -> str:
    assert cfg.remote_user and cfg.remote_host and cfg.remote_path
    dest = f"{cfg.remote_user}@{cfg.remote_host}:{cfg.remote_path}"
    cmd = ["scp"]
    if cfg.ssh_identity_file:
        cmd.extend(["-i", cfg.ssh_identity_file])
    cmd.extend([str(archive_path), dest])
    runner.run(cmd)
    return dest


def _file_sha256(path: Path, chunk_size: int = 1024 * 1024) -> str:
    sha = hashlib.sha256()
    with open(path, "rb") as fh:
        while block := fh.read(chunk_size):
            sha.update(block)
    return sha.hexdigest()


def create_backup(
    instance: InstanceConfig,
    passphrase: bytes | None,
    runner: CommandRunner,
    *,
    engine: DatabaseEngine | None = None,
    output_dir: Path | None = None,
    public_cert_path: Path | None = None,
    upload: bool = False,
) -> BackupResult:
    """Dump consistently, stream-encrypt as LDBK3 (.ldbk), and optionally upload via SCP."""
    backup_cfg = instance.backup or BackupConfig()
    resolved_cert = public_cert_path or (
        Path(backup_cfg.public_cert_path) if backup_cfg.public_cert_path else None
    )
    if resolved_cert is None and not passphrase:
        raise BackupError(
            "Provide either a public X.509 certificate (--public-cert / backup.public_cert_path) "
            "or a backup passphrase."
        )
    if upload and not backup_cfg.remote_enabled:
        raise BackupError(
            "Remote upload requested, but backup remote_user/remote_host/remote_path "
            "are not configured."
        )
    encryption_mode = "LDBK3-cert" if resolved_cert is not None else "LDBK3-passphrase"
    adapter = engine or get_engine(instance.service)
    dest_dir = output_dir or Path(backup_cfg.directory)
    data_dir = adapter.data_dir_on_mount(Path(instance.volume.mount_point))
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    archive_path = dest_dir / f"{instance.name}-{stamp}.ldbk"

    with tempfile.TemporaryDirectory(prefix="lockdown-dump-") as tmpdir:
        raw_dump_path = Path(tmpdir) / f"{instance.name}.dump"
        dump_res = adapter.dump(raw_dump_path, data_dir, runner)

        if runner.dry_run:
            uploaded_to = _upload_scp(archive_path, backup_cfg, runner) if upload else None
            return BackupResult(
                archive_path=archive_path,
                sha256="dry-run",
                size_bytes=0,
                format_name=dump_res.format_name,
                encryption_mode=encryption_mode,
                uploaded_to=uploaded_to,
            )

        try:
            digest = _file_sha256(raw_dump_path)
            manifest = {
                "manifest_version": 3,
                "instance": instance.name,
                "engine": adapter.engine_name,
                "format": dump_res.format_name,
                "created_at": stamp,
                "sha256": digest,
                "plaintext_bytes": raw_dump_path.stat().st_size,
            }
            cert_pem = None
            if resolved_cert is not None:
                if not resolved_cert.is_file():
                    raise BackupError(f"Backup public certificate not found: {resolved_cert}")
                cert_pem = resolved_cert.read_bytes()
            encrypted_size, _stream_sha, encryption_mode = encrypt_file_stream(
                raw_dump_path,
                archive_path,
                passphrase=None if cert_pem is not None else passphrase,
                cert_pem=cert_pem,
                manifest=manifest,
            )
        except (OSError, CryptoError) as exc:
            raise BackupError(str(exc)) from exc
        finally:
            secure_unlink(raw_dump_path)

    uploaded_to = _upload_scp(archive_path, backup_cfg, runner) if upload else None
    pruned = _prune_old_backups(dest_dir, instance.name, backup_cfg.retention_count)
    return BackupResult(
        archive_path=archive_path,
        sha256=digest,
        size_bytes=encrypted_size,
        format_name=dump_res.format_name,
        encryption_mode=encryption_mode,
        uploaded_to=uploaded_to,
        pruned_files=pruned,
    )


def restore_backup(
    instance: InstanceConfig,
    archive_path: Path,
    passphrase: bytes | None,
    runner: CommandRunner,
    *,
    engine: DatabaseEngine | None = None,
    private_key_path: Path | None = None,
    private_key_password: bytes | None = None,
    force: bool = False,
) -> RestoreResult:
    """Decrypt (auto-detecting LDBK3, LDBK2, or LDBK1), verify SHA-256, and restore."""
    adapter = engine or get_engine(instance.service)
    if not archive_path.is_file():
        raise BackupError(f"Backup archive not found: {archive_path}")

    backup_cfg = instance.backup or BackupConfig()
    resolved_priv = private_key_path or (
        Path(backup_cfg.private_key_path) if backup_cfg.private_key_path else None
    )

    def _read_priv() -> bytes:
        if resolved_priv is None:
            raise BackupError(
                "Archive is certificate-encrypted. Supply --private-key <path> or set backup.private_key_path."
            )
        if not resolved_priv.is_file():
            raise BackupError(f"Backup private key not found: {resolved_priv}")
        return resolved_priv.read_bytes()

    with open(archive_path, "rb") as fh:
        magic = fh.read(5)
        mode_byte = fh.read(1) if magic == LDBK3_MAGIC else b""

    data_dir = adapter.data_dir_on_mount(Path(instance.volume.mount_point))
    with tempfile.TemporaryDirectory(prefix="lockdown-restore-") as tmpdir:
        restore_file = Path(tmpdir) / f"{instance.name}.restore"
        try:
            if magic == LDBK3_MAGIC:
                priv_pem = _read_priv() if mode_byte == b"\x02" else None
                manifest, actual_sha, encryption_mode = decrypt_file_stream(
                    archive_path,
                    restore_file,
                    passphrase=None if priv_pem is not None else passphrase,
                    private_key_pem=priv_pem,
                    private_key_password=private_key_password,
                )
            elif magic == LDBK2_MAGIC:
                encryption_mode = "LDBK2"
                plaintext, manifest = decrypt_bytes_with_private_key(
                    archive_path.read_bytes(),
                    _read_priv(),
                    password=private_key_password,
                )
                actual_sha = hashlib.sha256(plaintext).hexdigest()
                write_keyfile_atomic(restore_file, plaintext, overwrite=True)
            elif magic == LDBK_MAGIC:
                encryption_mode = "LDBK1"
                if not passphrase:
                    raise BackupError(
                        "Archive is passphrase-encrypted (LDBK1). Provide a backup passphrase."
                    )
                plaintext, manifest = decrypt_bytes(archive_path.read_bytes(), passphrase)
                actual_sha = hashlib.sha256(plaintext).hexdigest()
                write_keyfile_atomic(restore_file, plaintext, overwrite=True)
            else:
                raise BackupError(
                    "Unrecognized backup archive format (expected LDBK1, LDBK2, or LDBK3 header)."
                )

            expected_sha = manifest.get("sha256")
            if expected_sha != actual_sha:
                raise BackupError(
                    f"Backup integrity check failed: expected SHA-256 {expected_sha}, got {actual_sha}."
                )

            backup_engine = manifest.get("engine")
            if backup_engine and backup_engine != adapter.engine_name and not force:
                raise BackupError(
                    f"Backup engine mismatch: archive is for '{backup_engine}', "
                    f"target instance uses '{adapter.engine_name}'. Use --force to override."
                )

            adapter.restore(restore_file, data_dir, runner)
        except (OSError, CryptoError) as exc:
            raise BackupError(str(exc)) from exc
        finally:
            secure_unlink(restore_file)

    return RestoreResult(
        archive_path=archive_path,
        engine=str(backup_engine or adapter.engine_name),
        sha256=actual_sha,
        format_name=str(manifest.get("format", "unknown")),
        encryption_mode=encryption_mode,
    )
