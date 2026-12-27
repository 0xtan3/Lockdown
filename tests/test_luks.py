"""Tests for LUKS2 lifecycle commands, secret hygiene, rotation, resize, and teardown."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fakes import FakeCommandRunner
from lockdown.config import VolumeConfig
from lockdown.crypto.luks import LuksManager
from lockdown.errors import CryptoError
from lockdown.system import CommandResult


class TestLuksManager(unittest.TestCase):
    def _loop_volume(self, tmp: Path) -> VolumeConfig:
        return VolumeConfig(
            mode="loop",
            image_path=str(tmp / "pg.img"),
            size="1G",
            mount_point=str(tmp / "mnt"),
            filesystem="ext4",
        )

    def test_format_and_open_keep_secrets_out_of_argv(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vol = self._loop_volume(Path(tmp))
            secret = b"ultra-secret-passphrase-123"

            def handler(argv: list[str], _inp: bytes | None) -> CommandResult | None:
                if argv[:2] == ["cryptsetup", "status"]:
                    return CommandResult(command=tuple(argv), returncode=4)
                return None

            runner = FakeCommandRunner(handler=handler)
            luks = LuksManager(runner)

            luks.format_volume("/dev/loop7", vol, secret)
            luks.open_volume("/dev/loop7", "lockdown-pg", secret)

            fmt_call = next(c for c in runner.calls if "luksFormat" in c.argv)
            self.assertIn("--type", fmt_call.argv)
            self.assertIn("luks2", fmt_call.argv)
            self.assertIn("--key-file", fmt_call.argv)
            self.assertIn("-", fmt_call.argv)
            self.assertNotIn(secret.decode(), " ".join(fmt_call.argv))
            self.assertEqual(fmt_call.input_bytes, secret)
            self.assertTrue(fmt_call.sensitive_input)

            open_call = next(c for c in runner.calls if "luksOpen" in c.argv)
            self.assertNotIn(secret.decode(), " ".join(open_call.argv))
            self.assertEqual(open_call.input_bytes, secret)

    def test_open_volume_is_idempotent_when_already_open(self) -> None:
        runner = FakeCommandRunner(
            handler=lambda argv, _inp: CommandResult(command=tuple(argv), returncode=0)
        )
        luks = LuksManager(runner)
        luks.open_volume("/dev/loop7", "lockdown-pg", b"secret")
        self.assertFalse(any("luksOpen" in c.argv for c in runner.calls))

    def test_lock_orders_unmount_close_detach(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vol = self._loop_volume(Path(tmp))
            mnt = Path(vol.mount_point)
            mnt.mkdir()

            def handler(argv: list[str], _inp: bytes | None) -> CommandResult | None:
                if argv[:2] == ["losetup", "-j"]:
                    return CommandResult(command=tuple(argv), returncode=0, stdout=f"/dev/loop5: []: ({vol.image_path})\n")
                if argv[:2] == ["cryptsetup", "status"]:
                    return CommandResult(command=tuple(argv), returncode=0, stdout="active\n")
                return None

            runner = FakeCommandRunner(handler=handler)
            luks = LuksManager(runner)
            with patch("lockdown.crypto.luks.is_mounted", return_value=True):
                luks.lock(vol, "lockdown-pg")

            flat = [" ".join(c.argv[:2]) for c in runner.calls]
            umount_idx = next(i for i, cmd in enumerate(flat) if cmd.startswith("umount"))
            close_idx = next(i for i, cmd in enumerate(flat) if cmd == "cryptsetup luksClose")
            detach_idx = next(i for i, cmd in enumerate(flat) if cmd == "losetup -d")
            self.assertLess(umount_idx, close_idx)
            self.assertLess(close_idx, detach_idx)

    def test_rotate_key_verifies_before_removing_old(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vol = self._loop_volume(Path(tmp))

            def handler(argv: list[str], _inp: bytes | None) -> CommandResult | None:
                if argv[:2] == ["losetup", "-j"]:
                    return CommandResult(command=tuple(argv), returncode=0, stdout=f"/dev/loop3: []: ({vol.image_path})\n")
                return CommandResult(command=tuple(argv), returncode=0)

            runner = FakeCommandRunner(handler=handler)
            luks = LuksManager(runner)
            luks.rotate_key(vol, "lockdown-pg", b"old-secret-123", b"new-secret-456")

            seq = [c.argv[1] for c in runner.calls if c.argv[0] == "cryptsetup"]
            self.assertEqual(seq, ["open", "luksAddKey", "open", "luksRemoveKey"])

    def test_backup_header_only_detaches_loop_it_attached(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vol = self._loop_volume(Path(tmp))
            out = Path(tmp) / "hdr.bak"

            # Case 1: loop already attached (e.g. during Provisioner.setup before luksOpen)
            reused_runner = FakeCommandRunner(
                handler=lambda argv, _inp: CommandResult(
                    command=tuple(argv),
                    returncode=0,
                    stdout=f"/dev/loop0: []: ({vol.image_path})\n",
                )
                if argv[:2] == ["losetup", "-j"]
                else CommandResult(command=tuple(argv), returncode=0)
            )
            LuksManager(reused_runner).backup_header(vol, "lockdown-pg", out)
            self.assertFalse(any(c.argv[:2] == ["losetup", "-d"] for c in reused_runner.calls))

            # Case 2: loop not attached beforehand -> attach and detach cleanly
            own_runner = FakeCommandRunner(
                handler=lambda argv, _inp: CommandResult(
                    command=tuple(argv), returncode=1
                )
                if argv[:2] == ["losetup", "-j"]
                else CommandResult(
                    command=tuple(argv), returncode=0, stdout="/dev/loop4\n"
                )
                if argv[:3] == ["losetup", "-f", "--show"]
                else CommandResult(command=tuple(argv), returncode=0)
            )
            LuksManager(own_runner).backup_header(vol, "lockdown-pg", out)
            self.assertTrue(any(c.argv == ["losetup", "-d", "/dev/loop4"] for c in own_runner.calls))

    def test_rotate_key_aborts_if_new_key_verification_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vol = self._loop_volume(Path(tmp))
            open_calls = 0

            def handler(argv: list[str], _inp: bytes | None) -> CommandResult | None:
                nonlocal open_calls
                if argv[:2] == ["losetup", "-j"]:
                    return CommandResult(command=tuple(argv), returncode=0, stdout=f"/dev/loop3: []: ({vol.image_path})\n")
                if argv[:3] == ["cryptsetup", "open", "--test-passphrase"]:
                    open_calls += 1
                    return CommandResult(command=tuple(argv), returncode=0 if open_calls == 1 else 2)
                return CommandResult(command=tuple(argv), returncode=0)

            runner = FakeCommandRunner(handler=handler)
            luks = LuksManager(runner)
            with self.assertRaises(CryptoError):
                luks.rotate_key(vol, "lockdown-pg", b"old-secret-123", b"new-secret-456")

            self.assertFalse(any("luksRemoveKey" in c.argv for c in runner.calls))

    def test_refuses_formatting_root_os_device(self) -> None:
        vol = VolumeConfig(mode="block", device="/dev/sda1", mount_point="/mnt/db")
        runner = FakeCommandRunner()
        luks = LuksManager(runner)
        with patch("lockdown.crypto.luks.is_os_root_device", return_value=True):
            with self.assertRaises(CryptoError):
                luks.format_volume("/dev/sda1", vol, b"secret")
        self.assertEqual(runner.calls, [])

    def test_resize_loop_ext4_sequence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vol = self._loop_volume(Path(tmp))
            img = Path(vol.image_path or "")
            img.write_bytes(b"\x00" * (64 * 1024 * 1024))

            def handler(argv: list[str], _inp: bytes | None) -> CommandResult | None:
                if argv[:2] == ["losetup", "-j"]:
                    return CommandResult(command=tuple(argv), returncode=0, stdout=f"/dev/loop9: []: ({img})\n")
                return CommandResult(command=tuple(argv), returncode=0)

            runner = FakeCommandRunner(handler=handler)
            LuksManager(runner).resize(vol, "lockdown-pg", "2G")
            heads = [c.argv[0] for c in runner.calls]
            self.assertIn("fallocate", heads)
            self.assertIn("losetup", heads)
            self.assertIn("cryptsetup", heads)
            self.assertIn("resize2fs", heads)

            # Refuse shrinking.
            with self.assertRaises(CryptoError):
                LuksManager(runner).resize(vol, "lockdown-pg", "32M")

    def test_dry_run_unlock_returns_without_side_effects(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vol = self._loop_volume(Path(tmp))
            runner = FakeCommandRunner(dry_run=True)
            LuksManager(runner).unlock_and_mount(vol, "lockdown-pg", b"secret")
            self.assertTrue(any(c.argv[:3] == ["losetup", "-f", "--show"] for c in runner.calls))
            self.assertTrue(any(c.argv[:2] == ["cryptsetup", "luksOpen"] for c in runner.calls))
            self.assertTrue(any(c.argv[0] == "mount" for c in runner.calls))


if __name__ == "__main__":
    unittest.main()
