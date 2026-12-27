"""End-to-end Click CliRunner tests for Lockdown CLI commands."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from click.testing import CliRunner

from lockdown.cli import cli


class TestCli(unittest.TestCase):
    def test_init_dry_run_setup_and_export_compose(self) -> None:
        runner = CliRunner()
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "lockdown.yaml"
            init_res = runner.invoke(
                cli,
                [
                    "--config",
                    str(cfg_path),
                    "init",
                    "--engine",
                    "postgresql",
                    "--name",
                    "pg-dev",
                    "--mount",
                    f"{tmp}/mnt/pg",
                    "--image-path",
                    f"{tmp}/pg.img",
                    "--size",
                    "64M",
                    "--kms",
                    "keyfile",
                    "--keyfile-path",
                    f"{tmp}/pg.key",
                ],
            )
            self.assertEqual(init_res.exit_code, 0, init_res.output)
            self.assertTrue(cfg_path.is_file())

            setup_res = runner.invoke(
                cli,
                ["--config", str(cfg_path), "--dry-run", "setup", "--volume-only"],
            )
            self.assertEqual(setup_res.exit_code, 0, setup_res.output)
            self.assertIn("Setup complete: pg-dev", setup_res.output)
            self.assertIn("volume-only", setup_res.output)

            compose_dir = Path(tmp) / "compose"
            comp_res = runner.invoke(
                cli,
                ["--config", str(cfg_path), "export-compose", "--output-dir", str(compose_dir)],
            )
            self.assertEqual(comp_res.exit_code, 0, comp_res.output)
            self.assertTrue((compose_dir / "docker-compose.yml").is_file())
            self.assertTrue((compose_dir / ".env.example").is_file())

    def test_destroy_requires_matching_confirmation(self) -> None:
        runner = CliRunner()
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "lockdown.yaml"
            runner.invoke(
                cli,
                [
                    "--config",
                    str(cfg_path),
                    "init",
                    "--engine",
                    "mongodb",
                    "--name",
                    "mongo-dev",
                    "--mount",
                    f"{tmp}/mnt/mongo",
                    "--image-path",
                    f"{tmp}/mongo.img",
                    "--size",
                    "64M",
                ],
            )
            with patch("lockdown.cli.require_root"):
                res = runner.invoke(
                    cli,
                    ["--config", str(cfg_path), "--dry-run", "destroy"],
                    input="wrong-name\n",
                )
            self.assertNotEqual(res.exit_code, 0)

    def test_doctor_runs_cleanly(self) -> None:
        runner = CliRunner()
        res = runner.invoke(cli, ["doctor"])
        self.assertIn("Lockdown Host Diagnostics", res.output)
        self.assertIn("python", res.output)


if __name__ == "__main__":
    unittest.main()
