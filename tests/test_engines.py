"""Tests for PostgreSQL, MongoDB, MySQL, and generic database engine adapters."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import yaml
from fakes import FakeCommandRunner
from lockdown.config import ServiceConfig
from lockdown.engines import get_engine
from lockdown.system import CommandResult


class TestEngines(unittest.TestCase):
    def test_postgresql_configure_and_dump(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            conf = Path(tmp) / "conf.d" / "99-lockdown.conf"
            svc = ServiceConfig(engine="postgresql", config_path=str(conf), port=5433)
            engine = get_engine(svc, os_family="debian")

            runner = FakeCommandRunner(
                handler=lambda argv, _inp: CommandResult(
                    command=tuple(argv), returncode=0, stdout="-- pg dump sql\n"
                )
            )
            engine.configure_data_dir(Path("/mnt/pg/pgdata"), runner)
            self.assertIn("data_directory = '/mnt/pg/pgdata'", conf.read_text(encoding="utf-8"))

            dump_out = Path(tmp) / "pg.sql"
            res = engine.dump(dump_out, Path("/mnt/pg/pgdata"), runner)
            self.assertEqual(res.format_name, "pg_dumpall-sql")
            self.assertEqual(dump_out.read_text(encoding="utf-8"), "-- pg dump sql\n")

            healthy, _detail = engine.health_check(runner)
            self.assertTrue(healthy)
            self.assertEqual(runner.commands[-1], ["pg_isready", "-p", "5433"])

    def test_postgresql_version_detection_sorts_numerically(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "9.6").mkdir()
            (root / "16").mkdir()
            engine = get_engine(ServiceConfig(engine="postgresql"), os_family="debian")
            from unittest.mock import patch

            real_path = Path
            with patch(
                "lockdown.engines.postgresql.Path",
                side_effect=lambda p: root if p == "/etc/postgresql" else real_path(p),
            ):
                self.assertEqual(engine._detected_version(), "16")

    def test_mongodb_updates_yaml_preserving_other_keys(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "mongod.conf"
            cfg_path.write_text(
                yaml.safe_dump(
                    {
                        "storage": {"dbPath": "/var/lib/mongodb", "journal": {"enabled": True}},
                        "net": {"port": 27017, "bindIp": "127.0.0.1"},
                    }
                ),
                encoding="utf-8",
            )
            svc = ServiceConfig(engine="mongodb", config_path=str(cfg_path))
            engine = get_engine(svc, os_family="debian")
            runner = FakeCommandRunner(
                handler=lambda argv, _inp: CommandResult(
                    command=tuple(argv), returncode=0, stdout="1\n"
                )
            )
            backup = engine.configure_data_dir(Path("/mnt/mongo/mongodb"), runner)
            self.assertIsNotNone(backup)
            updated = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
            self.assertEqual(updated["storage"]["dbPath"], "/mnt/mongo/mongodb")
            self.assertTrue(updated["storage"]["journal"]["enabled"])
            self.assertEqual(updated["net"]["bindIp"], "127.0.0.1")

            healthy, _ = engine.health_check(runner)
            self.assertTrue(healthy)

    def test_mysql_writes_dropin_and_dumps(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cnf = Path(tmp) / "99-lockdown.cnf"
            svc = ServiceConfig(engine="mysql", config_path=str(cnf), port=3307)
            engine = get_engine(svc, os_family="debian")
            runner = FakeCommandRunner(
                handler=lambda argv, _inp: CommandResult(
                    command=tuple(argv), returncode=0, stdout="-- mysql dump\n"
                )
            )
            engine.configure_data_dir(Path("/mnt/mysql/mysql"), runner)
            content = cnf.read_text(encoding="utf-8")
            self.assertIn("[mysqld]", content)
            self.assertIn("datadir = /mnt/mysql/mysql", content)

            dump_out = Path(tmp) / "mysql.sql"
            engine.dump(dump_out, Path("/mnt/mysql/mysql"), runner)
            self.assertEqual(dump_out.read_text(encoding="utf-8"), "-- mysql dump\n")

    def test_generic_dump_stops_and_restarts_service(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            svc = ServiceConfig(engine="generic", service_name="redis-server")
            engine = get_engine(svc, os_family="debian")

            def handler(argv: list[str], _inp: bytes | None) -> CommandResult:
                if argv[:2] == ["systemctl", "is-active"]:
                    return CommandResult(command=tuple(argv), returncode=0, stdout="active\n")
                return CommandResult(command=tuple(argv), returncode=0)

            runner = FakeCommandRunner(handler=handler)
            engine.dump(Path(tmp) / "redis.tar.gz", Path("/mnt/redis/data"), runner)
            actions = [c[:2] for c in runner.commands if c[0] in ("systemctl", "tar")]
            self.assertEqual(
                actions,
                [
                    ["systemctl", "is-active"],
                    ["systemctl", "stop"],
                    ["tar", "-czf"],
                    ["systemctl", "start"],
                ],
            )


if __name__ == "__main__":
    unittest.main()
