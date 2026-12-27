"""Tests for the self-hosted Supabase engine adapter, backups, and Compose export."""

from __future__ import annotations

import tarfile
import tempfile
import unittest
from pathlib import Path

import yaml
from click.testing import CliRunner
from fakes import FakeCommandRunner
from lockdown.cli import cli
from lockdown.config import (
    BackupConfig,
    InstanceConfig,
    LockdownConfig,
    ServiceConfig,
    VolumeConfig,
)
from lockdown.engines import get_engine, list_engines
from lockdown.errors import EngineError
from lockdown.infra.backup import create_backup, restore_backup
from lockdown.infra.compose import export_compose
from lockdown.system import CommandResult


class TestSupabase(unittest.TestCase):
    def test_registered_in_engine_list(self) -> None:
        self.assertIn("supabase", list_engines())

    def test_writes_compose_override_without_touching_upstream_compose(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            compose_file = root / "docker-compose.yml"
            compose_file.write_text("services:\n  db:\n    image: supabase/postgres:15\n", encoding="utf-8")
            override_file = root / "docker-compose.override.yml"
            target_mount = root / "mnt" / "supabase"

            svc = ServiceConfig(
                engine="supabase",
                config_path=str(compose_file),
                options={"db_service": "db", "storage_service": "storage"},
            )
            engine = get_engine(svc, os_family="debian")
            runner = FakeCommandRunner()
            backup = engine.configure_data_dir(target_mount, runner)
            self.assertIsNone(backup)
            self.assertTrue((target_mount / "db" / "data").is_dir())
            self.assertTrue((target_mount / "storage").is_dir())

            # Upstream compose file remains untouched.
            self.assertEqual(
                compose_file.read_text(encoding="utf-8"),
                "services:\n  db:\n    image: supabase/postgres:15\n",
            )
            override = yaml.safe_load(override_file.read_text(encoding="utf-8"))
            self.assertEqual(
                override["services"]["db"]["volumes"][0]["source"],
                str(target_mount / "db" / "data"),
            )
            self.assertEqual(
                override["services"]["db"]["volumes"][0]["target"],
                "/var/lib/postgresql/data",
            )
            self.assertEqual(
                override["services"]["storage"]["volumes"][0]["source"],
                str(target_mount / "storage"),
            )
            self.assertEqual(
                override["services"]["storage"]["volumes"][0]["target"],
                "/var/lib/storage",
            )

            # Rollback deletes newly created override file cleanly.
            engine.restore_config(backup, engine.config_path(), runner)
            self.assertFalse(override_file.exists())

    def test_lifecycle_health_and_install_guard(self) -> None:
        svc = ServiceConfig(
            engine="supabase",
            config_path="/opt/supabase/docker/docker-compose.yml",
            port=5432,
        )
        engine = get_engine(svc, os_family="debian")
        runner = FakeCommandRunner(
            handler=lambda argv, _inp: CommandResult(
                command=tuple(argv),
                returncode=0,
                stdout="abc123\n" if "ps" in argv else "accepting connections\n",
            )
        )
        with self.assertRaises(EngineError):
            engine.install(runner)

        self.assertTrue(engine.has_managed_service())
        self.assertTrue(engine.is_running(runner))
        engine.stop(runner)
        engine.start(runner)
        healthy, _detail = engine.health_check(runner)
        self.assertTrue(healthy)
        self.assertEqual(
            runner.commands[1],
            ["docker", "compose", "-f", "/opt/supabase/docker/docker-compose.yml", "stop"],
        )
        self.assertEqual(
            runner.commands[2],
            ["docker", "compose", "-f", "/opt/supabase/docker/docker-compose.yml", "up", "-d"],
        )
        self.assertEqual(
            runner.commands[3][:6],
            ["docker", "compose", "-f", "/opt/supabase/docker/docker-compose.yml", "exec", "-T"],
        )

    def test_encrypted_backup_and_restore_include_db_and_storage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mount_pt = root / "mnt"
            storage_dir = mount_pt / "supabase" / "storage"
            storage_dir.mkdir(parents=True)
            (storage_dir / "avatar.png").write_bytes(b"PNG-DATA")

            inst = InstanceConfig(
                name="supa-main",
                volume=VolumeConfig(
                    mode="loop",
                    image_path=str(root / "supa.img"),
                    size="64M",
                    mount_point=str(mount_pt),
                ),
                service=ServiceConfig(
                    engine="supabase",
                    config_path=str(root / "docker-compose.yml"),
                ),
                backup=BackupConfig(directory=str(root / "backups")),
            )

            restored_sql: list[bytes] = []
            rsync_called = False

            def handler(argv: list[str], inp: bytes | None) -> CommandResult:
                nonlocal rsync_called
                if "pg_dumpall" in argv:
                    return CommandResult(command=tuple(argv), returncode=0, stdout="CREATE TABLE t();\n")
                if "psql" in argv and inp is not None:
                    restored_sql.append(inp)
                if argv[0] == "rsync":
                    rsync_called = True
                    src = Path(argv[2].rstrip("/"))
                    self.assertTrue((src / "avatar.png").is_file())
                    self.assertEqual((src / "avatar.png").read_bytes(), b"PNG-DATA")
                return CommandResult(command=tuple(argv), returncode=0)

            runner = FakeCommandRunner(handler=handler)
            bres = create_backup(inst, b"supa-secret", runner)
            self.assertEqual(bres.format_name, "supabase-tar-gz")
            self.assertTrue(bres.archive_path.is_file())

            rres = restore_backup(inst, bres.archive_path, b"supa-secret", runner)
            self.assertEqual(rres.engine, "supabase")
            self.assertEqual(restored_sql, [b"CREATE TABLE t();\n"])
            self.assertTrue(rsync_called)

    def test_restore_rejects_path_traversal_archive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bad_tar = root / "evil.tar.gz"
            sql_file = root / "db.sql"
            sql_file.write_text("SELECT 1;\n", encoding="utf-8")
            with tarfile.open(bad_tar, mode="w:gz") as tar:
                tar.add(sql_file, arcname="../escape.txt")

            engine = get_engine(ServiceConfig(engine="supabase"), os_family="debian")
            with self.assertRaises(EngineError):
                engine.restore(bad_tar, root / "supabase", FakeCommandRunner())

    def test_export_compose_renders_valid_supabase_db_and_storage(self) -> None:
        cfg = LockdownConfig(
            instances=[
                InstanceConfig(
                    name="supa-prod",
                    volume=VolumeConfig(
                        mode="loop",
                        image_path="/var/lib/lockdown/supa.img",
                        size="50G",
                        mount_point="/mnt/lockdown/supa",
                    ),
                    service=ServiceConfig(engine="supabase"),
                )
            ]
        )
        with tempfile.TemporaryDirectory() as tmp:
            exported = export_compose(cfg, Path(tmp))
            parsed = yaml.safe_load(exported.compose_content)
            self.assertIn("supa-prod-db", parsed["services"])
            self.assertIn("supa-prod-storage", parsed["services"])

            db_svc = parsed["services"]["supa-prod-db"]
            st_svc = parsed["services"]["supa-prod-storage"]
            self.assertEqual(db_svc["volumes"][0]["source"], "/mnt/lockdown/supa/supabase/db/data")
            self.assertEqual(db_svc["volumes"][0]["target"], "/var/lib/postgresql/data")
            self.assertEqual(st_svc["volumes"][0]["source"], "/mnt/lockdown/supa/supabase/storage")
            self.assertEqual(st_svc["volumes"][0]["target"], "/var/lib/storage")
            self.assertEqual(
                st_svc["depends_on"]["supa-prod-db"]["condition"],
                "service_healthy",
            )
            self.assertIn("SUPA_PROD_JWT_SECRET=", exported.env_example_content)
            self.assertIn("SUPA_PROD_ANON_KEY=", exported.env_example_content)
            self.assertIn("SUPA_PROD_SERVICE_ROLE_KEY=", exported.env_example_content)

    def test_cli_init_accepts_supabase(self) -> None:
        runner = CliRunner()
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "lockdown.yaml"
            res = runner.invoke(
                cli,
                [
                    "--config",
                    str(cfg_path),
                    "init",
                    "--engine",
                    "supabase",
                    "--name",
                    "supa-dev",
                    "--mount",
                    f"{tmp}/mnt/supa",
                    "--image-path",
                    f"{tmp}/supa.img",
                    "--size",
                    "64M",
                ],
            )
            self.assertEqual(res.exit_code, 0, res.output)
            self.assertIn("supabase", cfg_path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
