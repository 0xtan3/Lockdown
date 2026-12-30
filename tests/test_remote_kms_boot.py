"""Tests for remote KMS systemd boot ordering, unlock retries, and doctor checks."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from click.testing import CliRunner
from lockdown.cli import cli
from lockdown.config import (
    InstanceConfig,
    KmsConfig,
    LockdownConfig,
    ServiceConfig,
    VolumeConfig,
    dump_config,
)
from lockdown.errors import KeyProviderError
from lockdown.infra.doctor import run_doctor
from lockdown.infra.systemd import render_systemd_units
from lockdown.kms.base import KeyProvider
from lockdown.kms.registry import fetch_key_with_retry


class _FlakyProvider(KeyProvider):
    def __init__(self, *, is_remote: bool, fail_times: int) -> None:
        self.name = "flaky"
        self.is_remote = is_remote
        self.fail_times = fail_times
        self.attempts = 0

    def get_key(self, instance_name: str, *, create: bool = False) -> bytes:
        self.attempts += 1
        if self.attempts <= self.fail_times:
            raise KeyProviderError(f"temporary failure #{self.attempts}")
        return b"recovered-key-bytes"

    def store_key(self, instance_name: str, key: bytes) -> None:
        return None

    def describe(self) -> str:
        return "flaky test provider"


class TestRemoteKmsBoot(unittest.TestCase):
    def _instance(self, provider: str, options: dict[str, object] | None = None) -> InstanceConfig:
        kf = "/etc/lockdown/keys/pg.key" if provider == "keyfile" else None
        return InstanceConfig(
            name="pg-ha",
            volume=VolumeConfig(
                mode="loop",
                image_path="/var/lib/lockdown/pg.img",
                size="1G",
                mount_point="/mnt/lockdown/pg-ha",
            ),
            kms=KmsConfig(
                provider=provider,  # type: ignore[arg-type]
                keyfile_path=kf,
                options=options or {},
            ),
            service=ServiceConfig(engine="postgresql"),
        )

    def test_local_kms_unit_keeps_local_fs_ordering(self) -> None:
        for provider in ("keyfile", "tpm2", "prompt"):
            units = render_systemd_units(
                self._instance(provider),
                config_path=Path("/etc/lockdown/lockdown.yaml"),
                service_unit="postgresql",
                lockdown_bin="/usr/local/bin/lockdown",
            )
            self.assertNotIn("network-online.target", units.mount_unit_content)
            self.assertIn("Before=local-fs.target postgresql.service", units.mount_unit_content)
            self.assertNotIn("--retries", units.mount_unit_content)

    def test_remote_kms_unit_waits_for_network_and_adds_retries(self) -> None:
        for provider in ("vault", "aws-kms"):
            units = render_systemd_units(
                self._instance(provider, {"open_retries": 4, "open_retry_delay": 3}),
                config_path=Path("/etc/lockdown/lockdown.yaml"),
                service_unit="postgresql",
                lockdown_bin="/usr/local/bin/lockdown",
            )
            text = units.mount_unit_content
            self.assertIn("Wants=network-online.target", text)
            self.assertIn("network-online.target", text)
            self.assertNotIn("Before=local-fs.target", text)
            self.assertIn("Before=postgresql.service", text)
            self.assertIn("--retries 4 --retry-delay 3", text)
            self.assertIn("TimeoutStartSec=180", text)

    def test_fetch_key_with_retry_exponential_backoff_and_recovery(self) -> None:
        provider = _FlakyProvider(is_remote=True, fail_times=3)
        sleeps: list[float] = []
        retries_logged: list[tuple[int, int, float]] = []

        key = fetch_key_with_retry(
            provider,
            "pg-ha",
            retries=5,
            retry_delay=2.0,
            max_delay=5.0,
            sleep_fn=sleeps.append,
            on_retry=lambda a, t, d, _e: retries_logged.append((a, t, d)),
        )
        self.assertEqual(key, b"recovered-key-bytes")
        self.assertEqual(provider.attempts, 4)
        # 2 -> 4 -> capped at 5
        self.assertEqual(sleeps, [2.0, 4.0, 5.0])
        self.assertEqual(retries_logged, [(1, 5, 2.0), (2, 5, 4.0), (3, 5, 5.0)])

    def test_fetch_key_with_retry_fails_closed_when_exhausted(self) -> None:
        provider = _FlakyProvider(is_remote=True, fail_times=10)
        sleeps: list[float] = []
        with self.assertRaises(KeyProviderError):
            fetch_key_with_retry(provider, "pg-ha", retries=3, retry_delay=1.0, sleep_fn=sleeps.append)
        self.assertEqual(provider.attempts, 3)
        self.assertEqual(sleeps, [1.0, 2.0])

    def test_fetch_key_with_retry_does_not_retry_local_provider(self) -> None:
        provider = _FlakyProvider(is_remote=False, fail_times=2)
        sleeps: list[float] = []
        with self.assertRaises(KeyProviderError):
            fetch_key_with_retry(provider, "pg-ha", retries=5, retry_delay=1.0, sleep_fn=sleeps.append)
        self.assertEqual(provider.attempts, 1)
        self.assertEqual(sleeps, [])

    def test_doctor_warns_on_remote_unit_missing_network_online(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            unit_dir = Path(tmp)
            unit_file = unit_dir / "lockdown-mount-pg-ha.service"
            unit_file.write_text("[Unit]\nAfter=local-fs-pre.target\n", encoding="utf-8")
            cfg = LockdownConfig(instances=[self._instance("vault", {"addr": "https://vault.local:8200"})])
            checks = run_doctor(cfg, unit_dir=unit_dir)
            sysd = next(c for c in checks if c.name == "systemd (pg-ha)")
            self.assertEqual(sysd.status, "warn")
            self.assertIn("network-online.target", sysd.detail)

            unit_file.write_text("[Unit]\nAfter=network-online.target\n", encoding="utf-8")
            checks2 = run_doctor(cfg, unit_dir=unit_dir)
            sysd2 = next(c for c in checks2 if c.name == "systemd (pg-ha)")
            self.assertEqual(sysd2.status, "ok")

    def test_cli_open_retries_on_remote_kms(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "lockdown.yaml"
            dump_config(
                LockdownConfig(instances=[self._instance("vault", {"addr": "https://vault.local:8200"})]),
                cfg_path,
            )
            flaky = _FlakyProvider(is_remote=True, fail_times=1)
            runner = CliRunner()
            with (
                patch("lockdown.cli.require_root"),
                patch("lockdown.cli.build_key_provider", return_value=flaky),
                patch("lockdown.cli.LuksManager.unlock_and_mount", return_value=Path("/mnt/lockdown/pg-ha")),
            ):
                res = runner.invoke(
                    cli,
                    ["--config", str(cfg_path), "open", "--retries", "3", "--retry-delay", "0"],
                )
            self.assertEqual(res.exit_code, 0, res.output)
            self.assertEqual(flaky.attempts, 2)
            self.assertIn("Retry 1/3", res.output)
            self.assertIn("Opened", res.output)


if __name__ == "__main__":
    unittest.main()
