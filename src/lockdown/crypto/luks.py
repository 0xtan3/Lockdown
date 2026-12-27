"""LUKS2 encrypted volume lifecycle manager (loop images and raw block devices)."""

from __future__ import annotations

import os
import shutil
import tempfile
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from lockdown.config import VolumeConfig
from lockdown.errors import CommandError, CryptoError
from lockdown.system import (
    CommandRunner,
    is_mounted,
    is_os_root_device,
    mounted_devices,
    parse_size_bytes,
)


@dataclass(frozen=True)
class LuksStatus:
    """Snapshot of a configured LUKS2 volume's runtime state."""

    mapper_name: str
    mapper_path: str
    mode: str
    backing_path: str
    loop_device: str | None
    mount_point: str
    is_open: bool
    is_mounted: bool
    cipher: str | None = None
    size_bytes: int | None = None
    used_bytes: int | None = None


def _secure_unlink(path: Path) -> None:
    """Best-effort overwrite and unlink for temporary secret files."""
    try:
        if path.is_file():
            size = path.stat().st_size
            with open(path, "r+b") as fh:
                fh.write(b"\x00" * size)
                fh.flush()
                os.fsync(fh.fileno())
    except OSError:
        pass
    finally:
        path.unlink(missing_ok=True)


class LuksManager:
    """Safe, idempotent wrapper around cryptsetup, losetup, mkfs, mount, and resize tools."""

    def __init__(self, runner: CommandRunner) -> None:
        self.runner = runner

    @staticmethod
    def mapper_path(mapper_name: str) -> Path:
        return Path(f"/dev/mapper/{mapper_name}")

    def find_loop_device(self, image_path: Path) -> str | None:
        """Return the active loop device attached to image_path, or None."""
        res = self.runner.run(["losetup", "-j", str(image_path)], check=False)
        if res.returncode != 0 or not res.stdout.strip():
            return None
        first_line = res.stdout.strip().splitlines()[0]
        if ":" not in first_line:
            return None
        return first_line.split(":", 1)[0].strip() or None

    def create_image(self, image_path: Path, size: str, *, sparse: bool = False) -> Path:
        """Allocate a loop-backed image file if it does not already exist."""
        if not self.runner.dry_run:
            image_path.parent.mkdir(parents=True, exist_ok=True)
        if image_path.exists():
            return image_path
        if sparse:
            self.runner.run(["truncate", "-s", size, str(image_path)])
        else:
            self.runner.run(["fallocate", "-l", size, str(image_path)])
        if not self.runner.dry_run and image_path.exists():
            os.chmod(image_path, 0o600)
        return image_path

    def attach_loop(self, image_path: Path) -> str:
        """Attach image_path to a free loop device idempotently using `losetup -f --show`."""
        existing = self.find_loop_device(image_path)
        if existing:
            return existing
        res = self.runner.run(["losetup", "-f", "--show", str(image_path)])
        loop_dev = res.stdout.strip()
        if self.runner.dry_run and not loop_dev:
            return "/dev/loop0"
        if not loop_dev.startswith("/dev/loop"):
            raise CryptoError(f"Unexpected loop device returned for {image_path}: '{loop_dev}'.")
        return loop_dev

    def detach_loop(self, loop_device: str) -> None:
        """Detach a loop device."""
        self.runner.run(["losetup", "-d", loop_device])

    def resolve_backing_device(self, volume: VolumeConfig, *, attach: bool = False) -> tuple[str, str | None]:
        """Return (cryptsetup_target_device, loop_device_or_none)."""
        if volume.mode == "block":
            assert volume.device is not None
            return volume.device, None
        assert volume.image_path is not None
        img = Path(volume.image_path)
        if attach:
            loop_dev = self.attach_loop(img)
            return loop_dev, loop_dev
        loop_dev = self.find_loop_device(img)
        return (loop_dev or str(img)), loop_dev

    def _assert_safe_to_format(self, target_device: str, mode: str) -> None:
        if mode != "block":
            return
        dev_path = Path(target_device)
        if is_os_root_device(dev_path):
            raise CryptoError(
                f"Refusing to format '{target_device}': it backs a critical OS mount point."
            )
        active = mounted_devices()
        if target_device in active:
            raise CryptoError(
                f"Refusing to format '{target_device}': currently mounted at {active[target_device]}."
            )

    def is_luks(self, device: str) -> bool:
        """Return True if device already carries a LUKS header."""
        res = self.runner.run(["cryptsetup", "isLuks", device], check=False)
        return res.returncode == 0

    def is_mapper_open(self, mapper_name: str) -> bool:
        """Return True if /dev/mapper/<mapper_name> is currently active."""
        res = self.runner.run(["cryptsetup", "status", mapper_name], check=False)
        if self.runner.dry_run:
            return False
        if res.returncode == 0:
            return True
        return self.mapper_path(mapper_name).exists()

    def format_volume(self, device: str, volume: VolumeConfig, key_bytes: bytes) -> None:
        """Format device as a LUKS2 container using key_bytes passed strictly via stdin."""
        self._assert_safe_to_format(device, volume.mode)
        if not key_bytes:
            raise CryptoError("Passphrase/key cannot be empty.")
        self.runner.run(
            [
                "cryptsetup",
                "luksFormat",
                "--type",
                "luks2",
                "--batch-mode",
                "--cipher",
                volume.cipher,
                "--key-size",
                str(volume.key_size),
                "--hash",
                volume.hash,
                "--pbkdf",
                volume.pbkdf,
                "--key-file",
                "-",
                device,
            ],
            input_bytes=key_bytes,
            sensitive_input=True,
        )

    def open_volume(self, device: str, mapper_name: str, key_bytes: bytes) -> Path:
        """Open a LUKS2 device at /dev/mapper/<mapper_name> idempotently."""
        if not key_bytes:
            raise CryptoError("Passphrase/key cannot be empty.")
        mpath = self.mapper_path(mapper_name)
        if self.is_mapper_open(mapper_name):
            return mpath
        self.runner.run(
            ["cryptsetup", "luksOpen", "--key-file", "-", device, mapper_name],
            input_bytes=key_bytes,
            sensitive_input=True,
        )
        return mpath

    def close_volume(self, mapper_name: str, *, loop_device: str | None = None) -> None:
        """Close LUKS2 mapper (if open) and detach loop device (if supplied)."""
        if self.runner.dry_run or self.is_mapper_open(mapper_name):
            self.runner.run(["cryptsetup", "luksClose", mapper_name])
        if loop_device:
            self.detach_loop(loop_device)

    def format_filesystem(self, mapper_path: Path, filesystem: str, label: str) -> None:
        """Create ext4 or xfs filesystem on the opened LUKS2 mapper."""
        fs_label = label[:16] if filesystem == "ext4" else label[:12]
        if filesystem == "ext4":
            self.runner.run(["mkfs.ext4", "-F", "-L", fs_label, str(mapper_path)])
        elif filesystem == "xfs":
            self.runner.run(["mkfs.xfs", "-f", "-L", fs_label, str(mapper_path)])
        else:
            raise CryptoError(f"Unsupported filesystem: '{filesystem}'.")

    def mount(self, mapper_path: Path, mount_point: Path, *, options: str = "defaults,nodev,nosuid") -> None:
        """Mount mapper_path onto mount_point idempotently."""
        if not self.runner.dry_run:
            mount_point.mkdir(parents=True, exist_ok=True)
            if is_mounted(mount_point):
                return
        cmd = ["mount"]
        if options:
            cmd.extend(["-o", options])
        cmd.extend([str(mapper_path), str(mount_point)])
        self.runner.run(cmd)

    def unmount(self, mount_point: Path) -> None:
        """Unmount mount_point if mounted."""
        if self.runner.dry_run or is_mounted(mount_point):
            self.runner.run(["umount", str(mount_point)])

    def unlock_and_mount(self, volume: VolumeConfig, mapper_name: str, key_bytes: bytes) -> Path:
        """Full bring-up sequence: attach loop (if needed) -> luksOpen -> mount."""
        target, _loop = self.resolve_backing_device(volume, attach=True)
        mpath = self.open_volume(target, mapper_name, key_bytes)
        self.mount(mpath, Path(volume.mount_point), options=volume.mount_options)
        return Path(volume.mount_point)

    def lock(self, volume: VolumeConfig, mapper_name: str) -> None:
        """Full ordered teardown: umount -> luksClose -> detach loop device."""
        self.unmount(Path(volume.mount_point))
        loop_dev = None
        if volume.mode == "loop" and volume.image_path:
            loop_dev = self.find_loop_device(Path(volume.image_path))
        self.close_volume(mapper_name, loop_device=loop_dev)

    def _attach_if_needed(self, volume: VolumeConfig) -> tuple[str, str | None, bool]:
        """Return (target_device, loop_device_or_none, attached_by_caller)."""
        if volume.mode == "block":
            assert volume.device is not None
            return volume.device, None, False
        assert volume.image_path is not None
        img = Path(volume.image_path)
        existing = self.find_loop_device(img)
        if existing:
            return existing, existing, False
        loop_dev = self.attach_loop(img)
        return loop_dev, loop_dev, True

    def backup_header(self, volume: VolumeConfig, mapper_name: str, output_path: Path | None = None) -> Path:
        """Save a 0600 LUKS2 header backup without exposing key material."""
        target, loop_dev, attached_here = self._attach_if_needed(volume)
        if output_path is None:
            stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
            output_path = Path(volume.header_backup_dir) / f"{mapper_name}-{stamp}.header.bak"
        if not self.runner.dry_run:
            output_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            self.runner.run(
                [
                    "cryptsetup",
                    "luksHeaderBackup",
                    target,
                    "--header-backup-file",
                    str(output_path),
                ]
            )
            if not self.runner.dry_run and output_path.exists():
                os.chmod(output_path, 0o600)
        finally:
            if attached_here and loop_dev:
                self.detach_loop(loop_dev)
        return output_path

    def restore_header(self, volume: VolumeConfig, backup_path: Path) -> None:
        """Restore a LUKS2 header from backup_path onto the backing device."""
        if not self.runner.dry_run and not backup_path.is_file():
            raise CryptoError(f"Header backup file not found: {backup_path}")
        target, loop_dev, attached_here = self._attach_if_needed(volume)
        try:
            self.runner.run(
                [
                    "cryptsetup",
                    "luksHeaderRestore",
                    "--batch-mode",
                    target,
                    "--header-backup-file",
                    str(backup_path),
                ]
            )
        finally:
            if attached_here and loop_dev:
                self.detach_loop(loop_dev)

    def test_key(self, device: str, key_bytes: bytes) -> bool:
        """Verify key_bytes unlocks device without modifying mappings."""
        res = self.runner.run(
            ["cryptsetup", "open", "--test-passphrase", "--key-file", "-", device],
            input_bytes=key_bytes,
            sensitive_input=True,
            check=False,
        )
        return res.returncode == 0

    def rotate_key(
        self,
        volume: VolumeConfig,
        mapper_name: str,
        old_key: bytes,
        new_key: bytes,
    ) -> None:
        """Safely rotate a LUKS2 passphrase: verify old -> add new -> verify new -> remove old."""
        if not old_key or not new_key:
            raise CryptoError("Both old and new keys must be non-empty.")
        if old_key == new_key:
            raise CryptoError("New key must differ from the existing key.")

        target, loop_dev, attached_here = self._attach_if_needed(volume)
        try:
            if not self.runner.dry_run and not self.test_key(target, old_key):
                raise CryptoError("Existing key failed verification; aborting rotation safely.")

            with tempfile.TemporaryDirectory(prefix="lockdown-rot-") as tmpdir:
                old_file = Path(tmpdir) / "old.key"
                new_file = Path(tmpdir) / "new.key"
                old_file.write_bytes(old_key)
                new_file.write_bytes(new_key)
                os.chmod(old_file, 0o600)
                os.chmod(new_file, 0o600)
                try:
                    self.runner.run(
                        [
                            "cryptsetup",
                            "luksAddKey",
                            "--batch-mode",
                            "--key-file",
                            str(old_file),
                            target,
                            str(new_file),
                        ]
                    )
                    if not self.runner.dry_run and not self.test_key(target, new_key):
                        raise CryptoError(
                            "New key failed verification after luksAddKey; old key was NOT removed."
                        )
                    self.runner.run(
                        [
                            "cryptsetup",
                            "luksRemoveKey",
                            "--batch-mode",
                            target,
                            str(old_file),
                        ]
                    )
                finally:
                    _secure_unlink(old_file)
                    _secure_unlink(new_file)
        finally:
            if attached_here and loop_dev:
                self.detach_loop(loop_dev)

    def resize(
        self,
        volume: VolumeConfig,
        mapper_name: str,
        new_size: str,
        key_bytes: bytes | None = None,
    ) -> None:
        """Grow a LUKS2 container and its ext4/xfs filesystem online."""
        target_bytes = parse_size_bytes(new_size)
        if volume.mode == "loop":
            assert volume.image_path is not None
            img = Path(volume.image_path)
            if not self.runner.dry_run and img.exists():
                current_bytes = img.stat().st_size
                if target_bytes <= current_bytes:
                    raise CryptoError(
                        f"New size ({new_size}) must exceed current image size ({current_bytes} bytes). "
                        "Shrinking is not supported automatically."
                    )
            if volume.sparse:
                self.runner.run(["truncate", "-s", new_size, str(img)])
            else:
                self.runner.run(["fallocate", "-l", new_size, str(img)])
            loop_dev = self.attach_loop(img)
            self.runner.run(["losetup", "-c", loop_dev])

        resize_cmd = ["cryptsetup", "resize"]
        input_bytes = None
        sensitive = False
        if key_bytes:
            resize_cmd.extend(["--key-file", "-"])
            input_bytes = key_bytes
            sensitive = True
        resize_cmd.append(mapper_name)
        self.runner.run(resize_cmd, input_bytes=input_bytes, sensitive_input=sensitive)

        mpath = self.mapper_path(mapper_name)
        if volume.filesystem == "ext4":
            self.runner.run(["resize2fs", str(mpath)])
        elif volume.filesystem == "xfs":
            self.runner.run(["xfs_growfs", volume.mount_point])

    def status(self, volume: VolumeConfig, mapper_name: str) -> LuksStatus:
        """Inspect runtime state for a configured volume."""
        backing = volume.image_path if volume.mode == "loop" else volume.device
        assert backing is not None
        loop_dev = (
            self.find_loop_device(Path(backing))
            if volume.mode == "loop"
            else None
        )
        mpath = self.mapper_path(mapper_name)
        mpoint = Path(volume.mount_point)
        res = self.runner.run(["cryptsetup", "status", mapper_name], check=False)
        is_open = res.returncode == 0 and not self.runner.dry_run
        cipher = None
        if is_open:
            for line in res.stdout.splitlines():
                stripped = line.strip()
                if stripped.startswith("cipher:"):
                    cipher = stripped.split(":", 1)[1].strip()
                    break
        mounted = is_mounted(mpoint) if not self.runner.dry_run else False
        size_bytes = None
        used_bytes = None
        if mounted:
            try:
                usage = shutil.disk_usage(mpoint)
                size_bytes = usage.total
                used_bytes = usage.used
            except OSError:
                pass
        elif volume.mode == "loop" and Path(backing).is_file():
            try:
                size_bytes = Path(backing).stat().st_size
            except OSError:
                pass
        return LuksStatus(
            mapper_name=mapper_name,
            mapper_path=str(mpath),
            mode=volume.mode,
            backing_path=backing,
            loop_device=loop_dev,
            mount_point=volume.mount_point,
            is_open=is_open,
            is_mounted=mounted,
            cipher=cipher,
            size_bytes=size_bytes,
            used_bytes=used_bytes,
        )

    def remove_loop_image(self, volume: VolumeConfig) -> None:
        """Delete a loop backing image file (caller must confirm destructively)."""
        if volume.mode != "loop" or not volume.image_path:
            return
        img = Path(volume.image_path)
        if not self.runner.dry_run and img.exists():
            try:
                img.unlink()
            except OSError as exc:
                raise CommandError(["rm", str(img)], 1, stderr=str(exc)) from exc
