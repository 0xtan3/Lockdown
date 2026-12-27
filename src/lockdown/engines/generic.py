"""Generic encrypted directory / custom service adapter."""

from __future__ import annotations

import os
from pathlib import Path

from lockdown.engines.base import DatabaseEngine, DumpResult, safe_extract_tar_gz
from lockdown.system import CommandRunner


class GenericEngine(DatabaseEngine):
    """Fallback adapter for arbitrary stateful directories (SQLite, ClickHouse, uploads)."""

    engine_name = "generic"
    default_data_subdir = "data"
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

    def default_port(self) -> int | None:
        return self.config.port

    def container_data_dir(self) -> str:
        return self.config.container_data_dir or "/data"

    def install(self, runner: CommandRunner) -> None:
        # Generic services manage their own packages.
        return None

    def health_check(self, runner: CommandRunner) -> tuple[bool, str]:
        unit = self.service_name()
        if not unit:
            return True, "no service_name configured"
        if runner.dry_run:
            return True, f"dry-run (systemctl is-active {unit})"
        if self.is_running(runner):
            return True, f"{unit} is active"
        return False, f"{unit} is not active"

    def configure_data_dir(self, new_data_dir: Path, runner: CommandRunner) -> Path | None:
        # Generic adapter does not rewrite arbitrary application configs.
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
        return DumpResult(path=output_path, format_name="tar-gz", engine=self.engine_name)

    def restore(self, dump_path: Path, data_dir: Path, runner: CommandRunner) -> None:
        unit = self.service_name()
        was_running = bool(unit) and self.is_running(runner)
        if was_running:
            self.stop(runner)
        try:
            if not runner.dry_run:
                safe_extract_tar_gz(dump_path, data_dir, label="generic backup")
            else:
                runner.run(["tar", "-xzf", str(dump_path), "-C", str(data_dir)])
        finally:
            if was_running:
                self.start(runner)
