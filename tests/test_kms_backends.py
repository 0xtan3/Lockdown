"""Unit tests for Vault/OpenBao (KV v2 + AppRole + mTLS config), AWS KMS, and TPM2 providers."""

from __future__ import annotations

import base64
import io
import json
import os
import stat
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import patch

from fakes import FakeCommandRunner
from lockdown.config import KmsConfig
from lockdown.errors import KeyProviderError
from lockdown.kms import (
    AwsKmsKeyProvider,
    Tpm2KeyProvider,
    VaultKeyProvider,
    build_key_provider,
)
from lockdown.system import CommandResult


class _FakeHttpResponse(io.BytesIO):
    def __enter__(self) -> _FakeHttpResponse:
        return self

    def __exit__(self, *_args: object) -> None:
        self.close()


class TestVaultProvider(unittest.TestCase):
    def test_rejects_plain_http_without_opt_in_and_partial_mtls(self) -> None:
        with self.assertRaises(KeyProviderError):
            VaultKeyProvider(addr="http://vault.local:8200")
        with self.assertRaises(KeyProviderError):
            VaultKeyProvider(addr="https://vault.local:8200", client_cert="/etc/cert.pem")

    def test_create_get_and_approle_login_kv2(self) -> None:
        store: dict[str, dict[str, str]] = {}
        seen_requests: list[tuple[str, str, str | None]] = []

        def fake_opener(req, timeout=15):
            method = req.get_method()
            path = req.full_url.split("vault.internal:8200", 1)[1]
            token = req.get_header("X-vault-token")
            seen_requests.append((method, path, token))
            if method == "POST" and path == "/v1/auth/approle/login":
                return _FakeHttpResponse(json.dumps({"auth": {"client_token": "tok-123"}}).encode())
            if method == "GET" and path.startswith("/v1/secret/data/"):
                if path not in store:
                    raise urllib.error.HTTPError(req.full_url, 404, "Not Found", hdrs=None, fp=None)  # type: ignore[arg-type]
                return _FakeHttpResponse(json.dumps({"data": {"data": store[path]}}).encode())
            if method == "POST" and path.startswith("/v1/secret/data/"):
                payload = json.loads(req.data.decode("utf-8"))
                store[path] = payload["data"]
                return _FakeHttpResponse(json.dumps({"data": {"version": 1}}).encode())
            raise AssertionError(f"Unexpected Vault call: {method} {path}")

        provider = VaultKeyProvider(
            addr="https://vault.internal:8200",
            role_id_env="TEST_ROLE_ID",
            secret_id_env="TEST_SECRET_ID",
            namespace="prod/db",
            client_cert="/tmp/client.pem",
            client_key="/tmp/client.key",
            opener=fake_opener,
        )
        with patch.dict(os.environ, {"TEST_ROLE_ID": "r1", "TEST_SECRET_ID": "s1"}):
            created = provider.get_key("pg-main", create=True)
            self.assertGreaterEqual(len(created), 48)
            fetched = provider.get_key("pg-main", create=False)
            self.assertEqual(fetched, created)

            provider.store_key("pg-main", b"rotated-binary-\x00\xff-key")
            self.assertEqual(provider.get_key("pg-main"), b"rotated-binary-\x00\xff-key")

        self.assertIn("mTLS", provider.describe())
        self.assertTrue(any(m == "POST" and p == "/v1/auth/approle/login" for m, p, _ in seen_requests))


class TestAwsKmsProvider(unittest.TestCase):
    def test_envelope_create_decrypt_and_rotate(self) -> None:
        class FakeKmsClient:
            def encrypt(self, KeyId: str, Plaintext: bytes, EncryptionContext: dict[str, str]):
                assert KeyId == "alias/lockdown-test"
                assert EncryptionContext["lockdown_instance"] == "pg-aws"
                # Deterministic reversible fake ciphertext strictly for unit test.
                return {"CiphertextBlob": b"ENC:" + Plaintext[::-1]}

            def decrypt(self, CiphertextBlob: bytes, KeyId: str, EncryptionContext: dict[str, str]):
                assert KeyId == "alias/lockdown-test"
                assert EncryptionContext["lockdown_instance"] == "pg-aws"
                assert CiphertextBlob.startswith(b"ENC:")
                return {"Plaintext": CiphertextBlob[4:][::-1]}

        with tempfile.TemporaryDirectory() as tmp:
            blob_path = Path(tmp) / "pg-aws.kms.b64"
            provider = AwsKmsKeyProvider(
                key_id="alias/lockdown-test",
                ciphertext_path=blob_path,
                kms_client=FakeKmsClient(),
            )
            created = provider.get_key("pg-aws", create=True)
            self.assertEqual(stat.S_IMODE(blob_path.stat().st_mode), 0o600)
            # Plaintext key must never be stored on disk.
            self.assertNotIn(created, base64.b64decode(blob_path.read_bytes()))
            self.assertEqual(provider.get_key("pg-aws"), created)

            provider.store_key("pg-aws", b"new-aws-key-999")
            self.assertEqual(provider.get_key("pg-aws"), b"new-aws-key-999")

    def test_factory_builds_aws_provider(self) -> None:
        prov = build_key_provider(
            KmsConfig(provider="aws-kms", options={"key_id": "alias/my-key", "region": "us-east-1"})
        )
        self.assertIsInstance(prov, AwsKmsKeyProvider)


class TestTpm2Provider(unittest.TestCase):
    def test_seal_and_unseal_via_clevis(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            blob_path = Path(tmp) / "db.jwe"

            def handler(argv: list[str], inp: bytes | None) -> CommandResult:
                assert inp is not None
                if argv[0] == "clevis-encrypt-tpm2":
                    jwe = "JWE:" + base64.b64encode(inp).decode("ascii")
                    return CommandResult(command=tuple(argv), returncode=0, stdout=jwe)
                if argv[0] == "clevis-decrypt-tpm2":
                    txt = inp.decode("utf-8")
                    assert txt.startswith("JWE:")
                    return CommandResult(
                        command=tuple(argv),
                        returncode=0,
                        stdout=base64.b64decode(txt[4:]).decode("utf-8"),
                    )
                raise AssertionError(f"Unexpected cmd: {argv}")

            runner = FakeCommandRunner(handler=handler)
            provider = Tpm2KeyProvider(blob_path=blob_path, pcr_bank="sha256", pcr_ids="0,7", runner=runner)
            created = provider.get_key("pg-tpm", create=True)
            self.assertEqual(stat.S_IMODE(blob_path.stat().st_mode), 0o600)
            self.assertNotIn(created, blob_path.read_bytes())
            self.assertEqual(provider.get_key("pg-tpm"), created)

            enc_call = next(c for c in runner.calls if c.argv[0] == "clevis-encrypt-tpm2")
            self.assertTrue(enc_call.sensitive_input)
            self.assertEqual(json.loads(enc_call.argv[1]), {"pcr_bank": "sha256", "pcr_ids": "0,7"})

    def test_rejects_invalid_pcr_ids(self) -> None:
        with self.assertRaises(KeyProviderError):
            Tpm2KeyProvider(pcr_ids="7;rm -rf /")


if __name__ == "__main__":
    unittest.main()
