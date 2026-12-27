"""Consistent logical dumps encrypted with AES-256-GCM (LDBK1) and optional SCP upload."""

from __future__ import annotations

import hashlib
import os
import tempfile
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from lockdown.config import BackupConfig, InstanceConfig
from lockdown.crypto.keys import (
    LDBK2_MAGIC,
    LDBK_MAGIC,
    decrypt_bytes,
    decrypt_bytes_with_private_key,
    encrypt_bytes,
    encrypt_bytes_with_cert,
    write_keyfile_atomic,
)
from lockdown.crypto.luks import _secure_unlink
from lockdown.engines.base import DatabaseEngine
from lockdown.engines.registry import get_engine
from lockdown.errors import BackupError, CryptoError
from lockdown.system import CommandRunner


@dataclass(frozen=True)
class BackupResult:
    """Result metadata returned after creating an encrypted backup archive."""

    archive_path: Path
    sha256: str
    size_bytes: int
    format_name: str
    encryption_mode: str = "LDBK1"
    uploaded_to: str | None = None
    pruned_files: tuple[Path, ...] = ()


@dataclass(frozen=True)
class RestoreResult:
    """Result metadata returned after verifying and restoring an encrypted backup."""

    archive_path: Path
    engine: str
    sha256: str
    format_name: str
    encryption_mode: str = "LDBK1"


def _prune_old_backups(backup_dir: Path, instance_name: str, keep: int) -> tuple[Path, ...]:
    if not backup_dir.is_dir():
        return ()
    candidates = sorted(
        backup_dir.glob(f"{instance_name}-*.ldbk"),
        key=lambda p: p.name,
    )
    if len(candidates) <= keep:
        return ()
    to_remove = candidates[: len(candidates) - keep]
    removed: list[Path] = []
    for old_file in to_remove:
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
    """Dump consistently, encrypt as LDBK2 (public X.509 cert) or LDBK1 (passphrase), and optionally upload."""
    backup_cfg = instance.backup or BackupConfig()
    resolved_cert = public_cert_path or (
        Path(backup_cfg.public_cert_path) if backup_cfg.public_cert_path else None
    )
    if resolved_cert is None and not passphrase:
        raise BackupError(
            "Provide either a public X.509 certificate (--public-cert / backup.public_cert_path) "
            "or a backup passphrase."
        )
    encryption_mode = "LDBK2" if resolved_cert is not None else "LDBK1"
    adapter = engine or get_engine(instance.service)
    dest_dir = output_dir or Path(backup_cfg.directory)
    data_dir = adapter.data_dir_on_mount(Path(instance.volume.mount_point))
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    archive_path = dest_dir / f"{instance.name}-{stamp}.ldbk"

    with tempfile.TemporaryDirectory(prefix="lockdown-dump-") as tmpdir:
        raw_dump_path = Path(tmpdir) / f"{instance.name}.dump"
        dump_res = adapter.dump(raw_dump_path, data_dir, runner)

        if runner.dry_run:
            uploaded_to = None
            if upload:
                if not backup_cfg.remote_enabled:
                    raise BackupError(
                        "Remote upload requested, but backup remote_user/remote_host/remote_path "
                        "are not configured."
                    )
                uploaded_to = _upload_scp(archive_path, backup_cfg, runner)
            return BackupResult(
                archive_path=archive_path,
                sha256="dry-run",
                size_bytes=0,
                format_name=dump_res.format_name,
                encryption_mode=encryption_mode,
                uploaded_to=uploaded_to,
            )

        try:
            payload = raw_dump_path.read_bytes()
        except OSError as exc:
            raise BackupError(f"Failed to read dump output {raw_dump_path}: {exc}") from exc
        finally:
            _secure_unlink(raw_dump_path)

    digest = hashlib.sha256(payload).hexdigest()
    manifest = {
        "manifest_version": 2 if resolved_cert is not None else 1,
        "instance": instance.name,
        "engine": adapter.engine_name,
        "format": dump_res.format_name,
        "created_at": stamp,
        "sha256": digest,
        "plaintext_bytes": len(payload),
    }

    try:
        if resolved_cert is not None:
            if not resolved_cert.is_file():
                raise BackupError(f"Backup public certificate not found: {resolved_cert}")
            encrypted = encrypt_bytes_with_cert(
                payload,
                resolved_cert.read_bytes(),
                manifest=manifest,
            )
        else:
            assert passphrase is not None
            encrypted = encrypt_bytes(payload, passphrase, manifest=manifest)
        write_keyfile_atomic(archive_path, encrypted, overwrite=True)
    except (OSError, CryptoError) as exc:
        raise BackupError(str(exc)) from exc

    uploaded_to = None
    if upload:
        if not backup_cfg.remote_enabled:
            raise BackupError(
                "Remote upload requested, but backup remote_user/remote_host/remote_path "
                "are not configured."
            )
        uploaded_to = _upload_scp(archive_path, backup_cfg, runner)

    pruned = _prune_old_backups(dest_dir, instance.name, backup_cfg.retention_count)
    return BackupResult(
        archive_path=archive_path,
        sha256=digest,
        size_bytes=len(encrypted),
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
    """Decrypt (auto-detecting LDBK1 vs LDBK2), verify SHA-256, and restore an .ldbk archive."""
    adapter = engine or get_engine(instance.service)
    if not archive_path.is_file():
        raise BackupError(f"Backup archive not found: {archive_path}")

    backup_cfg = instance.backup or BackupConfig()
    try:
        blob = archive_path.read_bytes()
    except OSError as exc:
        raise BackupError(f"Failed to read backup archive {archive_path}: {exc}") from exc

    try:
        if blob.startswith(LDBK2_MAGIC):
            encryption_mode = "LDBK2"
            resolved_priv = private_key_path or (
                Path(backup_cfg.private_key_path) if backup_cfg.private_key_path else None
            )
            if resolved_priv is None:
                raise BackupError(
                    "Archive is encrypted with a certificate (LDBK2). "
                    "Supply --private-key <path> or set backup.private_key_path."
                )
            if not resolved_priv.is_file():
                raise BackupError(f"Backup private key not found: {resolved_priv}")
            plaintext, manifest = decrypt_bytes_with_private_key(
                blob,
                resolved_priv.read_bytes(),
                password=private_key_password,
            )
        elif blob.startswith(LDBK_MAGIC):
            encryption_mode = "LDBK1"
            if not passphrase:
                raise BackupError(
                    "Archive is passphrase-encrypted (LDBK1). Provide a backup passphrase."
                )
            plaintext, manifest = decrypt_bytes(blob, passphrase)
        else:
            raise BackupError("Unrecognized backup archive format (expected LDBK1 or LDBK2 header).")
    except (OSError, CryptoError) as exc:
        raise BackupError(str(exc)) from exc

    expected_sha = manifest.get("sha256")
    actual_sha = hashlib.sha256(plaintext).hexdigest()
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

    data_dir = adapter.data_dir_on_mount(Path(instance.volume.mount_point))
    with tempfile.TemporaryDirectory(prefix="lockdown-restore-") as tmpdir:
        restore_file = Path(tmpdir) / f"{instance.name}.restore"
        restore_file.write_bytes(plaintext)
        os.chmod(restore_file, 0o600)
        try:
            adapter.restore(restore_file, data_dir, runner)
        finally:
            _secure_unlink(restore_file)

    return RestoreResult(
        archive_path=archive_path,
        engine=str(backup_engine or adapter.engine_name),
        sha256=actual_sha,
        format_name=str(manifest.get("format", "unknown")),
        encryption_mode=encryption_mode,
    )
