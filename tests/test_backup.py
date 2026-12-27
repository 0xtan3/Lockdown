"""Tests for encrypted .ldbk backup, restore, retention pruning, and SCP upload."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from fakes import FakeCommandRunner
from lockdown.config import BackupConfig, InstanceConfig, ServiceConfig, VolumeConfig
from lockdown.errors import BackupError
from lockdown.infra.backup import create_backup, restore_backup
from lockdown.system import CommandResult


class TestBackup(unittest.TestCase):
    def _instance(self, backup_dir: Path, *, with_remote: bool = False) -> InstanceConfig:
        backup = BackupConfig(
            directory=str(backup_dir),
            retention_count=2,
            remote_user="bk" if with_remote else None,
            remote_host="bk.internal" if with_remote else None,
            remote_path="/srv/bk" if with_remote else None,
            ssh_identity_file="/root/.ssh/bk_key" if with_remote else None,
        )
        return InstanceConfig(
            name="pg-main",
            volume=VolumeConfig(
                mode="loop",
                image_path="/var/lib/lockdown/pg.img",
                size="1G",
                mount_point="/mnt/lockdown/pg",
            ),
            service=ServiceConfig(engine="postgresql"),
            backup=backup,
        )

    def test_backup_restore_roundtrip_and_wrong_key(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bdir = Path(tmp) / "backups"
            inst = self._instance(bdir, with_remote=True)
            restored_bytes: list[bytes] = []

            def handler(argv: list[str], inp: bytes | None) -> CommandResult:
                if "pg_dumpall" in argv:
                    return CommandResult(command=tuple(argv), returncode=0, stdout="SELECT 42;\n")
                if "psql" in argv and inp is not None:
                    restored_bytes.append(inp)
                return CommandResult(command=tuple(argv), returncode=0)

            runner = FakeCommandRunner(handler=handler)
            res = create_backup(inst, b"backup-pass-123", runner, upload=True)
            self.assertTrue(res.archive_path.is_file())
            self.assertEqual(res.uploaded_to, "bk@bk.internal:/srv/bk")
            self.assertTrue(
                any(c.argv[:3] == ["scp", "-i", "/root/.ssh/bk_key"] for c in runner.calls)
            )

            with self.assertRaises(BackupError):
                restore_backup(inst, res.archive_path, b"bad-pass", runner)

            rres = restore_backup(inst, res.archive_path, b"backup-pass-123", runner)
            self.assertEqual(rres.sha256, res.sha256)
            self.assertEqual(restored_bytes, [b"SELECT 42;\n"])

    def test_retention_pruning(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bdir = Path(tmp) / "backups"
            bdir.mkdir()
            # Pre-seed 3 older archives so retention_count=2 prunes the oldest two once a 4th is added.
            for stamp in ("20250101T000000Z", "20250102T000000Z", "20250103T000000Z"):
                (bdir / f"pg-main-{stamp}.ldbk").write_bytes(b"old")

            inst = self._instance(bdir)
            runner = FakeCommandRunner(
                handler=lambda argv, _inp: CommandResult(
                    command=tuple(argv), returncode=0, stdout="dump\n"
                )
            )
            res = create_backup(inst, b"pw", runner)
            self.assertEqual(len(res.pruned_files), 2)
            remaining = sorted(p.name for p in bdir.glob("pg-main-*.ldbk"))
            self.assertEqual(len(remaining), 2)
            self.assertIn(res.archive_path.name, remaining)


if __name__ == "__main__":
    unittest.main()
