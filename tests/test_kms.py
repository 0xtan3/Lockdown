"""Tests for KMS provider registry, local providers, and external stubs."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from lockdown.config import KmsConfig
from lockdown.errors import KeyProviderError
from lockdown.kms import build_key_provider, list_providers


class TestKms(unittest.TestCase):
    def test_keyfile_provider_creates_and_rotates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            kf = Path(tmp) / "pg.key"
            provider = build_key_provider(KmsConfig(provider="keyfile", keyfile_path=str(kf)))
            created = provider.get_key("pg", create=True)
            self.assertGreaterEqual(len(created), 48)
            self.assertEqual(provider.get_key("pg", create=False), created)

            provider.store_key("pg", b"new-rotated-key-material-0123456789")
            self.assertEqual(provider.get_key("pg", create=False), b"new-rotated-key-material-0123456789")

    def test_prompt_provider_confirms_on_create(self) -> None:
        provider = build_key_provider(KmsConfig(provider="prompt"))
        with patch("getpass.getpass", side_effect=["pw1", "pw1"]):
            self.assertEqual(provider.get_key("pg", create=True), b"pw1")
        with patch("getpass.getpass", side_effect=["pw1", "pw2"]):
            with self.assertRaises(KeyProviderError):
                provider.get_key("pg", create=True)

    def test_external_stubs_fail_with_actionable_message(self) -> None:
        for name in ("vault", "aws-kms", "gcp-kms", "azure-kv", "tpm2"):
            self.assertIn(name, list_providers())
            provider = build_key_provider(KmsConfig(provider=name))  # type: ignore[arg-type]
            with self.assertRaises(KeyProviderError) as ctx:
                provider.get_key("db")
            self.assertIn("stub", str(ctx.exception).lower())


if __name__ == "__main__":
    unittest.main()
