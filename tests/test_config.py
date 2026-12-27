"""Tests for Pydantic v2 config schema loading, validation, and serialization."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from lockdown.config import (
    BackupConfig,
    InstanceConfig,
    KmsConfig,
    LockdownConfig,
    ServiceConfig,
    VolumeConfig,
    dump_config,
    load_config,
)
from lockdown.errors import ConfigError


class TestConfig(unittest.TestCase):
    def test_valid_round_trip(self) -> None:
        cfg = LockdownConfig(
            instances=[
                InstanceConfig(
                    name="pg-main",
                    volume=VolumeConfig(
                        mode="loop",
                        image_path="/var/lib/lockdown/pg.img",
                        size="10G",
                        mount_point="/mnt/lockdown/pg",
                    ),
                    kms=KmsConfig(provider="keyfile", keyfile_path="/etc/lockdown/pg.key"),
                    service=ServiceConfig(engine="postgresql", port=5432),
                    backup=BackupConfig(directory="/var/backups/pg", retention_count=14),
                )
            ]
        )
        self.assertEqual(cfg.instances[0].mapper_name, "lockdown-pg-main")

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "lockdown.yaml"
            dump_config(cfg, path)
            reloaded = load_config(path)
            self.assertEqual(reloaded.instances[0].name, "pg-main")
            self.assertEqual(reloaded.instances[0].mapper_name, "lockdown-pg-main")
            self.assertEqual(reloaded.instances[0].service.port, 5432)

    def test_load_example_config(self) -> None:
        example = Path(__file__).resolve().parent.parent / "lockdown.yaml.example"
        cfg = load_config(example)
        self.assertEqual(len(cfg.instances), 4)
        self.assertEqual(
            [i.name for i in cfg.instances],
            ["pg-main", "mongo-main", "supabase-main", "redis-data"],
        )

    def test_rejects_extra_unknown_fields(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.yaml"
            path.write_text(
                "version: 2\n"
                "unknown_key: true\n"
                "instances:\n"
                "  - name: pg\n"
                "    volume:\n"
                "      mode: loop\n"
                "      image_path: /var/lib/lockdown/pg.img\n"
                "      size: 1G\n"
                "      mount_point: /mnt/pg\n"
                "    service:\n"
                "      engine: postgresql\n",
                encoding="utf-8",
            )
            with self.assertRaises(ConfigError) as ctx:
                load_config(path)
            self.assertIn("unknown_key", str(ctx.exception))

    def test_rejects_protected_mount_and_traversal(self) -> None:
        for bad_mount in ("/", "/etc", "/var", "/mnt/../etc/pg", "relative/path"):
            with self.assertRaises(ValueError):
                VolumeConfig(
                    mode="loop",
                    image_path="/var/lib/lockdown/pg.img",
                    size="1G",
                    mount_point=bad_mount,
                )

    def test_rejects_undersized_loop_volume(self) -> None:
        with self.assertRaises(ValueError):
            VolumeConfig(
                mode="loop",
                image_path="/var/lib/lockdown/small.img",
                size="16M",
                mount_point="/mnt/small",
            )

    def test_rejects_mismatched_mode_fields(self) -> None:
        with self.assertRaises(ValueError):
            VolumeConfig(mode="block", image_path="/tmp/a.img", mount_point="/mnt/a")
        with self.assertRaises(ValueError):
            VolumeConfig(
                mode="loop",
                image_path="/tmp/a.img",
                device="/dev/sdb",
                size="1G",
                mount_point="/mnt/a",
            )
        with self.assertRaises(ValueError):
            VolumeConfig(mode="block", device="/tmp/not-dev", mount_point="/mnt/a")

    def test_rejects_keyfile_without_path(self) -> None:
        with self.assertRaises(ValueError):
            KmsConfig(provider="keyfile")

    def test_rejects_partial_remote_backup(self) -> None:
        with self.assertRaises(ValueError):
            BackupConfig(remote_user="u", remote_host="h")

    def test_rejects_duplicate_mounts_mappers_and_names(self) -> None:
        inst1 = InstanceConfig(
            name="db1",
            volume=VolumeConfig(
                mode="loop",
                image_path="/var/lib/lockdown/db1.img",
                size="1G",
                mount_point="/mnt/shared",
            ),
            service=ServiceConfig(engine="postgresql"),
        )
        inst2 = InstanceConfig(
            name="db2",
            volume=VolumeConfig(
                mode="loop",
                image_path="/var/lib/lockdown/db2.img",
                size="1G",
                mount_point="/mnt/shared",
            ),
            service=ServiceConfig(engine="mongodb"),
        )
        with self.assertRaises(ValueError):
            LockdownConfig(instances=[inst1, inst2])

    def test_get_instance_requires_flag_when_multiple(self) -> None:
        cfg = LockdownConfig(
            instances=[
                InstanceConfig(
                    name="pg",
                    volume=VolumeConfig(
                        mode="loop", image_path="/tmp/pg.img", size="1G", mount_point="/mnt/pg"
                    ),
                    service=ServiceConfig(engine="postgresql"),
                ),
                InstanceConfig(
                    name="mongo",
                    volume=VolumeConfig(
                        mode="loop", image_path="/tmp/mongo.img", size="1G", mount_point="/mnt/mongo"
                    ),
                    service=ServiceConfig(engine="mongodb"),
                ),
            ]
        )
        with self.assertRaises(ConfigError):
            cfg.get_instance(None)
        self.assertEqual(cfg.get_instance("mongo").name, "mongo")


if __name__ == "__main__":
    unittest.main()
