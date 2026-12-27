"""MongoDB database adapter."""

from __future__ import annotations

import os
from pathlib import Path

import yaml

from lockdown.engines.base import DatabaseEngine, DumpResult
from lockdown.errors import EngineError
from lockdown.system import CommandRunner


class MongoDBEngine(DatabaseEngine):
    """Adapter for MongoDB (mongod) Community and Enterprise deployments."""

    engine_name = "mongodb"
    default_data_subdir = "mongodb"
    default_data_dir_mode = 0o750

    def service_name(self) -> str:
        return self.config.service_name or "mongod"

    def user_group(self) -> tuple[str, str]:
        default_user = "mongod" if self.os_family == "rhel" else "mongodb"
        return (self.config.user or default_user, self.config.group or default_user)

    def source_data_dir(self) -> Path | None:
        if self.config.source_data_dir:
            return Path(self.config.source_data_dir)
        return Path("/var/lib/mongo" if self.os_family == "rhel" else "/var/lib/mongodb")

    def config_path(self) -> Path:
        if self.config.config_path:
            return Path(self.config.config_path)
        return Path("/etc/mongod.conf")

    def default_port(self) -> int:
        return self.config.port or 27017

    def container_data_dir(self) -> str:
        return self.config.container_data_dir or "/data/db"

    def install(self, runner: CommandRunner) -> None:
        if self.os_family == "debian":
            runner.run(["apt-get", "update"])
            runner.run(["apt-get", "install", "-y", "mongodb-org"])
        elif self.os_family == "rhel":
            runner.run(["dnf", "install", "-y", "mongodb-org"])
        else:
            raise EngineError(
                f"Automatic MongoDB install is unsupported on OS family '{self.os_family}'. "
                "Add the official MongoDB repo or install manually, then set service.install_packages: false."
            )

    def health_check(self, runner: CommandRunner) -> tuple[bool, str]:
        port = str(self.default_port())
        cmd = [
            "mongosh",
            "--quiet",
            "--port",
            port,
            "--eval",
            "db.runCommand({ ping: 1 }).ok",
        ]
        res = runner.run(cmd, check=False)
        if res.dry_run:
            return True, f"dry-run (mongosh ping port {port})"
        if res.returncode == 0 and res.stdout.strip().endswith("1"):
            return True, f"ping ok on port {port}"
        detail = res.stderr.strip() or res.stdout.strip() or f"mongosh exited {res.returncode}"
        return False, detail

    def configure_data_dir(self, new_data_dir: Path, runner: CommandRunner) -> Path | None:
        target = self.config_path()
        backup = self._backup_existing_file(target, runner)
        if runner.dry_run:
            return None
        doc: dict[str, object] = {}
        if target.is_file():
            loaded = yaml.safe_load(target.read_text(encoding="utf-8"))
            if loaded is None:
                doc = {}
            elif isinstance(loaded, dict):
                doc = loaded
            else:
                raise EngineError(f"MongoDB config {target} must be a YAML mapping.")
        storage = doc.get("storage")
        if not isinstance(storage, dict):
            storage = {}
            doc["storage"] = storage
        storage["dbPath"] = str(new_data_dir)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
        return backup

    def dump(self, output_path: Path, data_dir: Path, runner: CommandRunner) -> DumpResult:
        cmd = ["mongodump", f"--archive={output_path}", "--gzip"]
        uri = self.config.options.get("uri")
        if uri:
            cmd.extend(["--uri", str(uri)])
        else:
            cmd.extend(["--port", str(self.default_port())])
        if not runner.dry_run:
            output_path.parent.mkdir(parents=True, exist_ok=True)
        runner.run(cmd)
        if not runner.dry_run and output_path.exists():
            os.chmod(output_path, 0o600)
        return DumpResult(path=output_path, format_name="mongodump-archive-gz", engine=self.engine_name)

    def restore(self, dump_path: Path, data_dir: Path, runner: CommandRunner) -> None:
        cmd = ["mongorestore", f"--archive={dump_path}", "--gzip", "--drop"]
        uri = self.config.options.get("uri")
        if uri:
            cmd.extend(["--uri", str(uri)])
        else:
            cmd.extend(["--port", str(self.default_port())])
        runner.run(cmd)
