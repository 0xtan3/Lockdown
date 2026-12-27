"""Self-hosted Supabase adapter (PostgreSQL db/data + Storage objects)."""

from __future__ import annotations

import os
import tarfile
import tempfile
from pathlib import Path

import yaml

from lockdown.engines.base import DatabaseEngine, DumpResult
from lockdown.errors import EngineError
from lockdown.system import CommandRunner


class SupabaseEngine(DatabaseEngine):
    """Adapter for self-hosted Supabase deployments (Postgres + Storage volumes)."""

    engine_name = "supabase"
    default_data_subdir = "supabase"
    default_data_dir_mode = 0o750

    def _compose_file(self) -> Path | None:
        raw = self.config.options.get("compose_file")
        if raw:
            return Path(str(raw))
        if self.config.config_path:
            cfg = Path(self.config.config_path)
            if cfg.name.startswith("docker-compose"):
                return cfg
        return None

    def _db_service(self) -> str:
        return str(self.config.options.get("db_service", "db"))

    def _storage_service(self) -> str:
        return str(self.config.options.get("storage_service", "storage"))

    def _db_user(self) -> str:
        return str(self.config.options.get("db_user", "postgres"))

    def service_name(self) -> str | None:
        return self.config.service_name

    def has_managed_service(self) -> bool:
        return bool(self.service_name() or self._compose_file())

    def user_group(self) -> tuple[str | None, str | None]:
        # Containerized Supabase manages UIDs inside mounted subdirectories;
        # only chown on the host when explicitly configured.
        return (self.config.user, self.config.group)

    def source_data_dir(self) -> Path | None:
        if self.config.source_data_dir:
            return Path(self.config.source_data_dir)
        volumes_dir = self.config.options.get("volumes_dir")
        if volumes_dir:
            return Path(str(volumes_dir))
        return None

    def config_path(self) -> Path | None:
        override = self.config.options.get("override_path")
        if override:
            return Path(str(override))
        compose = self._compose_file()
        if compose is not None:
            return compose.with_name("docker-compose.override.yml")
        if self.config.config_path:
            return Path(self.config.config_path)
        return None

    def default_port(self) -> int:
        return self.config.port or 5432

    def container_data_dir(self) -> str:
        return self.config.container_data_dir or "/var/lib/postgresql/data"

    def storage_container_dir(self) -> str:
        return str(self.config.options.get("storage_container_dir", "/var/lib/storage"))

    def install(self, runner: CommandRunner) -> None:
        # Self-hosted Supabase is deployed via Docker Compose images, not apt/dnf packages.
        raise EngineError(
            "Self-hosted Supabase is deployed via Docker Compose. "
            "Run `lockdown export-compose` or clone supabase/supabase/docker, "
            "and set service.install_packages: false."
        )

    def stop(self, runner: CommandRunner) -> None:
        unit = self.service_name()
        if unit:
            runner.run(["systemctl", "stop", unit])
            return
        compose = self._compose_file()
        if compose is not None:
            runner.run(["docker", "compose", "-f", str(compose), "stop"])

    def start(self, runner: CommandRunner) -> None:
        unit = self.service_name()
        if unit:
            runner.run(["systemctl", "start", unit])
            return
        compose = self._compose_file()
        if compose is not None:
            runner.run(["docker", "compose", "-f", str(compose), "up", "-d"])

    def is_running(self, runner: CommandRunner) -> bool:
        unit = self.service_name()
        if unit:
            res = runner.run(["systemctl", "is-active", unit], check=False)
            return res.returncode == 0 and res.stdout.strip() == "active"
        compose = self._compose_file()
        if compose is not None:
            res = runner.run(
                ["docker", "compose", "-f", str(compose), "ps", "--status", "running", "-q", self._db_service()],
                check=False,
            )
            return res.returncode == 0 and bool(res.stdout.strip())
        return False

    def health_check(self, runner: CommandRunner) -> tuple[bool, str]:
        port = str(self.default_port())
        user = self._db_user()
        compose = self._compose_file()
        if compose is not None:
            cmd = [
                "docker",
                "compose",
                "-f",
                str(compose),
                "exec",
                "-T",
                self._db_service(),
                "pg_isready",
                "-U",
                user,
                "-p",
                port,
            ]
        else:
            cmd = ["pg_isready", "-U", user, "-p", port]
        res = runner.run(cmd, check=False)
        if res.dry_run:
            return True, f"dry-run ({' '.join(cmd)})"
        if res.returncode == 0:
            return True, res.stdout.strip() or f"supabase db accepting connections on port {port}"
        detail = res.stdout.strip() or res.stderr.strip() or f"pg_isready exited {res.returncode}"
        return False, detail

    def configure_data_dir(self, new_data_dir: Path, runner: CommandRunner) -> Path | None:
        """Create encrypted db/data + storage dirs and write docker-compose.override.yml."""
        db_data_dir = new_data_dir / "db" / "data"
        storage_dir = new_data_dir / "storage"
        if not runner.dry_run:
            db_data_dir.mkdir(parents=True, exist_ok=True)
            storage_dir.mkdir(parents=True, exist_ok=True)

        target = self.config_path()
        if target is None:
            return None

        backup = self._backup_existing_file(target, runner)
        if runner.dry_run:
            return None

        doc: dict[str, object] = {}
        if target.is_file():
            loaded = yaml.safe_load(target.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                doc = loaded
        services = doc.get("services")
        if not isinstance(services, dict):
            services = {}
            doc["services"] = services

        db_svc = self._db_service()
        storage_svc = self._storage_service()
        services[db_svc] = {
            "volumes": [
                {
                    "type": "bind",
                    "source": str(db_data_dir),
                    "target": self.container_data_dir(),
                }
            ]
        }
        if bool(self.config.options.get("encrypt_storage", True)):
            services[storage_svc] = {
                "volumes": [
                    {
                        "type": "bind",
                        "source": str(storage_dir),
                        "target": self.storage_container_dir(),
                    }
                ]
            }

        target.parent.mkdir(parents=True, exist_ok=True)
        header = "# Managed by Lockdown v2.0 — redirects Supabase stateful volumes onto LUKS2.\n"
        target.write_text(header + yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
        return backup

    def dump(self, output_path: Path, data_dir: Path, runner: CommandRunner) -> DumpResult:
        """Dump Supabase PostgreSQL (pg_dumpall) + Storage files into a single tar.gz archive."""
        user = self._db_user()
        port = str(self.default_port())
        compose = self._compose_file()
        if compose is not None:
            cmd = [
                "docker",
                "compose",
                "-f",
                str(compose),
                "exec",
                "-T",
                self._db_service(),
                "pg_dumpall",
                "-U",
                user,
                "--clean",
                "--if-exists",
            ]
        else:
            cmd = ["pg_dumpall", "-U", user, "-p", port, "--clean", "--if-exists"]

        res = runner.run(cmd)
        if runner.dry_run:
            return DumpResult(path=output_path, format_name="supabase-tar-gz", engine=self.engine_name)

        output_path.parent.mkdir(parents=True, exist_ok=True)
        storage_dir = data_dir / "storage"
        with tempfile.TemporaryDirectory(prefix="lockdown-supabase-dump-") as tmpdir:
            sql_path = Path(tmpdir) / "db.sql"
            sql_path.write_text(res.stdout, encoding="utf-8")
            with tarfile.open(output_path, mode="w:gz") as tar:
                tar.add(sql_path, arcname="db.sql")
                if storage_dir.is_dir():
                    tar.add(storage_dir, arcname="storage")
        os.chmod(output_path, 0o600)
        return DumpResult(path=output_path, format_name="supabase-tar-gz", engine=self.engine_name)

    def restore(self, dump_path: Path, data_dir: Path, runner: CommandRunner) -> None:
        """Restore db.sql and optional storage/ files from a supabase-tar-gz archive."""
        user = self._db_user()
        port = str(self.default_port())
        compose = self._compose_file()
        if compose is not None:
            psql_cmd = [
                "docker",
                "compose",
                "-f",
                str(compose),
                "exec",
                "-T",
                self._db_service(),
                "psql",
                "-U",
                user,
                "-v",
                "ON_ERROR_STOP=1",
                "-d",
                "postgres",
            ]
        else:
            psql_cmd = ["psql", "-U", user, "-p", port, "-v", "ON_ERROR_STOP=1", "-d", "postgres"]

        if runner.dry_run:
            runner.run(psql_cmd, input_bytes=b"")
            return

        with tempfile.TemporaryDirectory(prefix="lockdown-supabase-restore-") as tmpdir:
            extract_root = Path(tmpdir)
            with tarfile.open(dump_path, mode="r:gz") as tar:
                # Guard against path traversal inside archive members.
                for member in tar.getmembers():
                    member_path = (extract_root / member.name).resolve()
                    if not str(member_path).startswith(str(extract_root.resolve()) + os.sep) and member_path != extract_root.resolve():
                        raise EngineError(f"Unsafe path in Supabase backup archive: {member.name}")
                tar.extractall(extract_root, filter="data")

            sql_path = extract_root / "db.sql"
            if not sql_path.is_file():
                raise EngineError("Supabase backup archive is missing 'db.sql'.")
            runner.run(psql_cmd, input_bytes=sql_path.read_bytes())

            extracted_storage = extract_root / "storage"
            if extracted_storage.is_dir():
                target_storage = data_dir / "storage"
                target_storage.mkdir(parents=True, exist_ok=True)
                runner.run(["rsync", "-aHAX", f"{extracted_storage}/", f"{target_storage}/"])
