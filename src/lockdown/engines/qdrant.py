"""Qdrant vector database adapter (encrypted collections & storage under LUKS2)."""

from __future__ import annotations

import os
from pathlib import Path

from lockdown.engines.base import DatabaseEngine, DumpResult, safe_extract_tar_gz
from lockdown.errors import EngineError
from lockdown.system import CommandRunner


class QdrantEngine(DatabaseEngine):
    """Adapter for Qdrant vector database (Docker Compose or systemd service)."""

    engine_name = "qdrant"
    default_data_subdir = "qdrant"
    default_data_dir_mode = 0o750

    def service_name(self) -> str | None:
        return self.config.service_name

    def user_group(self) -> tuple[str | None, str | None]:
        return (self.config.user, self.config.group)

    def source_data_dir(self) -> Path | None:
        if self.config.source_data_dir:
            return Path(self.config.source_data_dir)
        return None

    def config_path(self) -> Path | None:
        if self.config.config_path:
            return Path(self.config.config_path)
        return None

    def default_port(self) -> int:
        return self.config.port or 6333

    def container_data_dir(self) -> str:
        return self.config.container_data_dir or "/qdrant/storage"

    def install(self, runner: CommandRunner) -> None:
        raise EngineError(
            "Qdrant is deployed via Docker Compose or official binary release. "
            "Run `lockdown export-compose` and set service.install_packages: false."
        )

    def health_check(self, runner: CommandRunner) -> tuple[bool, str]:
        port = self.default_port()
        url = f"http://127.0.0.1:{port}/healthz"
        res = runner.run(["curl", "-sf", url], check=False)
        if res.dry_run:
            return True, f"dry-run (curl -sf {url})"
        if res.returncode == 0:
            return True, res.stdout.strip() or f"healthy on port {port}"
        detail = res.stderr.strip() or res.stdout.strip() or f"curl exited {res.returncode}"
        return False, detail

    def configure_data_dir(self, new_data_dir: Path, runner: CommandRunner) -> Path | None:
        if not runner.dry_run:
            new_data_dir.mkdir(parents=True, exist_ok=True)
        return None

    def dump(self, output_path: Path, data_dir: Path, runner: CommandRunner) -> DumpResult:
        unit = self.service_name()
        was_running = bool(unit) and self.is_running(runner)
        if was_running:
            self.stop(runner)
        try:
            if not runner.dry_run:
                output_path.parent.mkdir(parents=True, exist_ok=True)
            runner.run(["tar", "-czf", str(output_path), "-C", str(data_dir), "."])
            if not runner.dry_run and output_path.exists():
                os.chmod(output_path, 0o600)
        finally:
            if was_running:
                self.start(runner)
        return DumpResult(path=output_path, format_name="qdrant-tar-gz", engine=self.engine_name)

    def restore(self, dump_path: Path, data_dir: Path, runner: CommandRunner) -> None:
        unit = self.service_name()
        was_running = bool(unit) and self.is_running(runner)
        if was_running:
            self.stop(runner)
        try:
            if not runner.dry_run:
                safe_extract_tar_gz(dump_path, data_dir, label="Qdrant backup")
        finally:
            if was_running:
                self.start(runner)
