"""Tests for Redis and Qdrant engine adapters and Docker Compose exports."""

from __future__ import annotations

import tarfile
import tempfile
import unittest
from pathlib import Path

import yaml
from fakes import FakeCommandRunner
from lockdown.config import InstanceConfig, LockdownConfig, ServiceConfig, VolumeConfig
from lockdown.engines import get_engine, list_engines
from lockdown.errors import EngineError
from lockdown.infra.compose import export_compose
from lockdown.system import CommandResult


class TestRedisAndQdrant(unittest.TestCase):
    def test_engines_registered(self) -> None:
        engines = list_engines()
        self.assertIn("redis", engines)
        self.assertIn("qdrant", engines)

    def test_redis_configure_health_and_dump(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            conf = root / "redis.conf"
            conf.write_text("port 6379\ndir /var/lib/redis\n", encoding="utf-8")
            svc = ServiceConfig(engine="redis", config_path=str(conf), port=6380)
            engine = get_engine(svc, os_family="debian")

            runner = FakeCommandRunner(
                handler=lambda argv, _inp: CommandResult(
                    command=tuple(argv), returncode=0, stdout="PONG\n"
                )
            )
            engine.configure_data_dir(root / "mnt" / "redis", runner)
            self.assertIn(f"dir {root / 'mnt' / 'redis'}", conf.read_text(encoding="utf-8"))

            healthy, _ = engine.health_check(runner)
            self.assertTrue(healthy)
            engine.dump(root / "redis.tar.gz", root / "mnt" / "redis", runner)
            self.assertIn(["redis-cli", "-p", "6380", "SAVE"], runner.commands)
            self.assertTrue(any(c[0] == "tar" and "-czf" in c for c in runner.commands))

    def test_qdrant_health_and_traversal_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            svc = ServiceConfig(engine="qdrant", port=6333)
            engine = get_engine(svc, os_family="debian")
            with self.assertRaises(EngineError):
                engine.install(FakeCommandRunner())

            runner = FakeCommandRunner(
                handler=lambda argv, _inp: CommandResult(
                    command=tuple(argv), returncode=0, stdout="healthz check passed\n"
                )
            )
            healthy, _ = engine.health_check(runner)
            self.assertTrue(healthy)
            self.assertEqual(runner.commands[0], ["curl", "-sf", "http://127.0.0.1:6333/healthz"])

            bad_tar = root / "evil.tar.gz"
            f = root / "x.txt"
            f.write_text("bad", encoding="utf-8")
            with tarfile.open(bad_tar, mode="w:gz") as tar:
                tar.add(f, arcname="../escape.txt")
            with self.assertRaises(EngineError):
                engine.restore(bad_tar, root / "qdrant", FakeCommandRunner())

    def test_export_compose_for_redis_and_qdrant(self) -> None:
        cfg = LockdownConfig(
            instances=[
                InstanceConfig(
                    name="redis-cache",
                    volume=VolumeConfig(
                        mode="loop",
                        image_path="/var/lib/lockdown/redis.img",
                        size="2G",
                        mount_point="/mnt/lockdown/redis",
                    ),
                    service=ServiceConfig(engine="redis"),
                ),
                InstanceConfig(
                    name="qdrant-vec",
                    volume=VolumeConfig(
                        mode="loop",
                        image_path="/var/lib/lockdown/qdrant.img",
                        size="10G",
                        mount_point="/mnt/lockdown/qdrant",
                    ),
                    service=ServiceConfig(engine="qdrant"),
                ),
            ]
        )
        with tempfile.TemporaryDirectory() as tmp:
            exported = export_compose(cfg, Path(tmp))
            parsed = yaml.safe_load(exported.compose_content)
            self.assertEqual(parsed["services"]["redis-cache"]["image"], "redis:7-alpine")
            self.assertEqual(
                parsed["services"]["redis-cache"]["volumes"][0]["source"],
                "/mnt/lockdown/redis/redis",
            )
            self.assertEqual(parsed["services"]["qdrant-vec"]["image"], "qdrant/qdrant:v1.12.1")
            self.assertEqual(
                parsed["services"]["qdrant-vec"]["volumes"][0]["target"],
                "/qdrant/storage",
            )


if __name__ == "__main__":
    unittest.main()
