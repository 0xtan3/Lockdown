"""MySQL / MariaDB database adapter."""

from __future__ import annotations

import os
from pathlib import Path

from lockdown.engines.base import DatabaseEngine, DumpResult
from lockdown.errors import EngineError
from lockdown.system import CommandRunner


class MySQLEngine(DatabaseEngine):
    """Adapter for MySQL and MariaDB servers."""

    engine_name = "mysql"
    default_data_subdir = "mysql"
    default_data_dir_mode = 0o750

    def service_name(self) -> str:
        if self.config.service_name:
            return self.config.service_name
        return "mysqld" if self.os_family == "rhel" else "mysql"

    def user_group(self) -> tuple[str, str]:
        return (self.config.user or "mysql", self.config.group or "mysql")

    def source_data_dir(self) -> Path | None:
        if self.config.source_data_dir:
            return Path(self.config.source_data_dir)
        return Path("/var/lib/mysql")

    def config_path(self) -> Path:
        if self.config.config_path:
            return Path(self.config.config_path)
        if self.os_family == "rhel":
            return Path("/etc/my.cnf.d/99-lockdown.cnf")
        return Path("/etc/mysql/mysql.conf.d/99-lockdown.cnf")

    def default_port(self) -> int:
        return self.config.port or 3306

    def container_data_dir(self) -> str:
        return self.config.container_data_dir or "/var/lib/mysql"

    def install(self, runner: CommandRunner) -> None:
        if self.os_family == "debian":
            runner.run(["apt-get", "update"])
            runner.run(["apt-get", "install", "-y", "mysql-server"])
        elif self.os_family == "rhel":
            runner.run(["dnf", "install", "-y", "mysql-server"])
        else:
            raise EngineError(
                f"Automatic MySQL install is unsupported on OS family '{self.os_family}'. "
                "Install MySQL/MariaDB manually and set service.install_packages: false."
            )

    def health_check(self, runner: CommandRunner) -> tuple[bool, str]:
        port = str(self.default_port())
        res = runner.run(["mysqladmin", "ping", "--port", port], check=False)
        if res.dry_run:
            return True, f"dry-run (mysqladmin ping --port {port})"
        if res.returncode == 0:
            return True, res.stdout.strip() or f"alive on port {port}"
        detail = res.stderr.strip() or res.stdout.strip() or f"mysqladmin exited {res.returncode}"
        return False, detail

    def configure_data_dir(self, new_data_dir: Path, runner: CommandRunner) -> Path | None:
        target = self.config_path()
        backup = self._backup_existing_file(target, runner)
        if not runner.dry_run:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(
                "# Managed by Lockdown v2.0 — do not edit manually.\n"
                "[mysqld]\n"
                f"datadir = {new_data_dir}\n",
                encoding="utf-8",
            )
        return backup

    def dump(self, output_path: Path, data_dir: Path, runner: CommandRunner) -> DumpResult:
        port = str(self.default_port())
        res = runner.run(
            [
                "mysqldump",
                "--all-databases",
                "--single-transaction",
                "--routines",
                "--triggers",
                "--port",
                port,
            ]
        )
        if not runner.dry_run:
            output_path.parent.mkdir(parents=True, exist_ok=True)
            output_path.write_text(res.stdout, encoding="utf-8")
            os.chmod(output_path, 0o600)
        return DumpResult(path=output_path, format_name="mysqldump-sql", engine=self.engine_name)

    def restore(self, dump_path: Path, data_dir: Path, runner: CommandRunner) -> None:
        port = str(self.default_port())
        payload = b"" if runner.dry_run else dump_path.read_bytes()
        runner.run(["mysql", "--port", port], input_bytes=payload)
