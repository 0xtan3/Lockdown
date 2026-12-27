"""Tests for Docker Compose export template validity."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import yaml
from lockdown.config import InstanceConfig, LockdownConfig, ServiceConfig, VolumeConfig
from lockdown.infra.compose import export_compose


class TestComposeExport(unittest.TestCase):
    def test_exports_valid_hardened_compose_for_pg_and_mongo(self) -> None:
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
                    service=ServiceConfig(engine="postgresql", version="16"),
                ),
                InstanceConfig(
                    name="mongo-main",
                    volume=VolumeConfig(
                        mode="block",
                        device="/dev/nvme1n1",
                        mount_point="/mnt/lockdown/mongo",
                    ),
                    service=ServiceConfig(engine="mongodb", version="7"),
                ),
            ]
        )
        with tempfile.TemporaryDirectory() as tmp:
            exported = export_compose(cfg, Path(tmp))
            parsed = yaml.safe_load(exported.compose_content)
            self.assertIn("services", parsed)
            pg = parsed["services"]["pg-main"]
            mongo = parsed["services"]["mongo-main"]

            self.assertEqual(pg["image"], "postgres:16-alpine")
            self.assertIn("no-new-privileges:true", pg["security_opt"])
            self.assertEqual(pg["volumes"][0]["source"], "/mnt/lockdown/pg/pgdata")
            self.assertEqual(pg["volumes"][0]["target"], "/var/lib/postgresql/data")

            self.assertEqual(mongo["image"], "mongo:7")
            self.assertEqual(mongo["volumes"][0]["source"], "/mnt/lockdown/mongo/mongodb")
            self.assertEqual(mongo["volumes"][0]["target"], "/data/db")

            self.assertIn("PG_MAIN_PASSWORD=", exported.env_example_content)
            self.assertIn("MONGO_MAIN_PASSWORD=", exported.env_example_content)


if __name__ == "__main__":
    unittest.main()
