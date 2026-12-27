"""Redis database adapter (RDB + AOF persistence under LUKS2)."""

from __future__ import annotations

import os
import re
import tarfile
from pathlib import Path

from lockdown.engines.base import DatabaseEngine, DumpResult
from lockdown.errors import EngineError
from lockdown.system import CommandRunner


class RedisEngine(DatabaseEngine):
    """Adapter for Redis servers (Debian/Ubuntu, RHEL, and Docker Compose)."""

    engine_name = "redis"
    default_data_subdir = "redis"
    default_data_dir_mode = 0o750

    def service_name(self) -> str:
        if self.config.service_name:
            return self.config.service_name
        return "redis" if self.os_family == "rhel" else "redis-server"

    def user_group(self) -> tuple[str, str]:
        return (self.config.user or "redis", self.config.group or "redis")

    def source_data_dir(self) -> Path | None:
        if self.config.source_data_dir:
            return Path(self.config.source_data_dir)
        return Path("/var/lib/redis")

    def config_path(self) -> Path:
        if self.config.config_path:
            return Path(self.config.config_path)
        return Path("/etc/redis.conf" if self.os_family == "rhel" else "/etc/redis/redis.conf")

    def default_port(self) -> int:
        return self.config.port or 6379

    def container_data_dir(self) -> str:
        return self.config.container_data_dir or "/data"

    def install(self, runner: CommandRunner) -> None:
        if self.os_family == "debian":
            runner.run(["apt-get", "update"])
            runner.run(["apt-get", "install", "-y", "redis-server"])
        elif self.os_family == "rhel":
            runner.run(["dnf", "install", "-y", "redis"])
        else:
            raise EngineError(
                f"Automatic Redis install is unsupported on OS family '{self.os_family}'. "
                "Install Redis manually and set service.install_packages: false."
            )

    def health_check(self, runner: CommandRunner) -> tuple[bool, str]:
        port = str(self.default_port())
        res = runner.run(["redis-cli", "-p", port, "ping"], check=False)
        if res.dry_run:
            return True, f"dry-run (redis-cli -p {port} ping)"
        if res.returncode == 0 and "PONG" in res.stdout.upper():
            return True, f"PONG on port {port}"
        detail = res.stderr.strip() or res.stdout.strip() or f"redis-cli exited {res.returncode}"
        return False, detail

    def configure_data_dir(self, new_data_dir: Path, runner: CommandRunner) -> Path | None:
        target = self.config_path()
        backup = self._backup_existing_file(target, runner)
        if runner.dry_run:
            return None
        dir_line = f"dir {new_data_dir}"
        if "conf.d" in target.parts:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(
                "# Managed by Lockdown v2.0 — do not edit manually.\n" + dir_line + "\n",
                encoding="utf-8",
            )
            return backup

        if not target.is_file():
            raise EngineError(f"Redis config file not found: {target}")
        content = target.read_text(encoding="utf-8")
        pattern = re.compile(r"^\s*dir\s+.*$", re.MULTILINE)
        if pattern.search(content):
            updated = pattern.sub(dir_line, content, count=1)
        else:
            updated = content.rstrip("\n") + "\n" + dir_line + "\n"
        target.write_text(updated, encoding="utf-8")
        return backup

    def dump(self, output_path: Path, data_dir: Path, runner: CommandRunner) -> DumpResult:
        port = str(self.default_port())
        runner.run(["redis-cli", "-p", port, "SAVE"])
        if not runner.dry_run:
            output_path.parent.mkdir(parents=True, exist_ok=True)
        runner.run(["tar", "-czf", str(output_path), "-C", str(data_dir), "."])
        if not runner.dry_run and output_path.exists():
            os.chmod(output_path, 0o600)
        return DumpResult(path=output_path, format_name="redis-tar-gz", engine=self.engine_name)

    def restore(self, dump_path: Path, data_dir: Path, runner: CommandRunner) -> None:
        was_running = self.is_running(runner)
        if was_running:
            self.stop(runner)
        try:
            if not runner.dry_run:
                data_dir.mkdir(parents=True, exist_ok=True)
                with tarfile.open(dump_path, mode="r:gz") as tar:
                    root = data_dir.resolve()
                    for member in tar.getmembers():
                        mp = (data_dir / member.name).resolve()
                        if not str(mp).startswith(str(root) + os.sep) and mp != root:
                            raise EngineError(f"Unsafe path in Redis backup archive: {member.name}")
                    tar.extractall(data_dir, filter="data")
        finally:
            if was_running:
                self.start(runner)
