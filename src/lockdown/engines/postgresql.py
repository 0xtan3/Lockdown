"""PostgreSQL database adapter."""

from __future__ import annotations

import os
import re
from pathlib import Path

from lockdown.engines.base import DatabaseEngine, DumpResult
from lockdown.errors import EngineError
from lockdown.system import CommandRunner


class PostgreSQLEngine(DatabaseEngine):
    """Adapter for Debian/Ubuntu and RHEL PostgreSQL clusters."""

    engine_name = "postgresql"
    default_data_subdir = "pgdata"
    default_data_dir_mode = 0o700

    def _detected_version(self) -> str | None:
        if self.config.version:
            return self.config.version
        base = Path("/etc/postgresql") if self.os_family == "debian" else Path("/var/lib/pgsql")
        if not base.is_dir():
            return None

        def _ver_key(name: str) -> tuple[int, ...]:
            return tuple(int(part) for part in name.split("."))

        versions = [
            p.name
            for p in base.iterdir()
            if p.is_dir() and all(part.isdigit() for part in p.name.split("."))
        ]
        return max(versions, key=_ver_key) if versions else None

    def service_name(self) -> str:
        if self.config.service_name:
            return self.config.service_name
        ver = self._detected_version()
        if self.os_family == "rhel" and ver:
            return f"postgresql-{ver}"
        return "postgresql"

    def user_group(self) -> tuple[str, str]:
        return (self.config.user or "postgres", self.config.group or "postgres")

    def source_data_dir(self) -> Path | None:
        if self.config.source_data_dir:
            return Path(self.config.source_data_dir)
        ver = self._detected_version()
        if ver:
            if self.os_family == "debian":
                return Path(f"/var/lib/postgresql/{ver}/main")
            return Path(f"/var/lib/pgsql/{ver}/data")
        return Path("/var/lib/postgresql/data")

    def config_path(self) -> Path:
        if self.config.config_path:
            return Path(self.config.config_path)
        ver = self._detected_version()
        if self.os_family == "debian" and ver:
            return Path(f"/etc/postgresql/{ver}/main/conf.d/99-lockdown.conf")
        if self.os_family == "rhel" and ver:
            return Path(f"/var/lib/pgsql/{ver}/data/postgresql.conf")
        return Path("/etc/postgresql/conf.d/99-lockdown.conf")

    def default_port(self) -> int:
        return self.config.port or 5432

    def container_data_dir(self) -> str:
        return self.config.container_data_dir or "/var/lib/postgresql/data"

    def install(self, runner: CommandRunner) -> None:
        ver = self.config.version
        if self.os_family == "debian":
            pkg = f"postgresql-{ver}" if ver else "postgresql"
            runner.run(["apt-get", "update"])
            runner.run(["apt-get", "install", "-y", pkg, "postgresql-client"])
        elif self.os_family == "rhel":
            pkg = f"postgresql{ver}-server" if ver else "postgresql-server"
            runner.run(["dnf", "install", "-y", pkg])
        else:
            raise EngineError(
                f"Automatic PostgreSQL install is unsupported on OS family '{self.os_family}'. "
                "Install PostgreSQL manually and set service.install_packages: false."
            )

    def health_check(self, runner: CommandRunner) -> tuple[bool, str]:
        port = str(self.default_port())
        res = runner.run(["pg_isready", "-p", port], check=False)
        if res.dry_run:
            return True, f"dry-run (pg_isready -p {port})"
        if res.returncode == 0:
            return True, res.stdout.strip() or f"accepting connections on port {port}"
        detail = res.stdout.strip() or res.stderr.strip() or f"pg_isready exited {res.returncode}"
        return False, detail

    def configure_data_dir(self, new_data_dir: Path, runner: CommandRunner) -> Path | None:
        target = self.config_path()
        line = f"data_directory = '{new_data_dir}'\n"
        if target.name.endswith(".conf") and "conf.d" in target.parts:
            backup = self._backup_existing_file(target, runner)
            if not runner.dry_run:
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text("# Managed by Lockdown\n" + line, encoding="utf-8")
            return backup

        backup = self._backup_existing_file(target, runner)
        if runner.dry_run:
            return None
        if not target.is_file():
            raise EngineError(f"PostgreSQL config file not found: {target}")
        content = target.read_text(encoding="utf-8")
        pattern = re.compile(r"^\s*#?\s*data_directory\s*=.*$", re.MULTILINE)
        if pattern.search(content):
            updated = pattern.sub(line.rstrip("\n"), content, count=1)
        else:
            updated = content.rstrip("\n") + "\n" + line
        target.write_text(updated, encoding="utf-8")
        return backup

    def dump(self, output_path: Path, data_dir: Path, runner: CommandRunner) -> DumpResult:
        user, _group = self.user_group()
        port = str(self.default_port())
        res = runner.run(
            ["runuser", "-u", user, "--", "pg_dumpall", "-p", port, "--clean", "--if-exists"]
        )
        if not runner.dry_run:
            output_path.parent.mkdir(parents=True, exist_ok=True)
            output_path.write_text(res.stdout, encoding="utf-8")
            os.chmod(output_path, 0o600)
        return DumpResult(path=output_path, format_name="pg_dumpall-sql", engine=self.engine_name)

    def restore(self, dump_path: Path, data_dir: Path, runner: CommandRunner) -> None:
        user, _group = self.user_group()
        port = str(self.default_port())
        payload = b"" if runner.dry_run else dump_path.read_bytes()
        runner.run(
            ["runuser", "-u", user, "--", "psql", "-p", port, "-v", "ON_ERROR_STOP=1", "-d", "postgres"],
            input_bytes=payload,
        )
