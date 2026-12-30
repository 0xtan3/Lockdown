"""HashiCorp Vault / OpenBao KV v2 key provider with optional mTLS and AppRole auth."""

from __future__ import annotations

import base64
import json
import os
import ssl
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from lockdown.crypto.keyfile import generate_passphrase, read_keyfile_checked
from lockdown.errors import CryptoError, KeyProviderError
from lockdown.kms.base import KeyProvider


class VaultKeyProvider(KeyProvider):
    """Stores and fetches LUKS2 keys in Vault / OpenBao KV v2 using Python stdlib HTTPS."""

    name = "vault"
    is_remote = True

    def __init__(
        self,
        *,
        addr: str,
        mount: str = "secret",
        path_prefix: str = "lockdown",
        namespace: str | None = None,
        token: str | None = None,
        token_env: str = "VAULT_TOKEN",  # noqa: S107 (env var name, not a secret)
        token_file: str | None = None,
        role_id_env: str | None = None,
        secret_id_env: str | None = None,
        auth_mount: str = "approle",
        ca_cert: str | None = None,
        client_cert: str | None = None,
        client_key: str | None = None,
        key_field: str = "luks_key",
        timeout: int = 15,
        allow_insecure_http: bool = False,
        opener: Any = None,
    ) -> None:
        cleaned_addr = addr.rstrip("/")
        parsed = urllib.parse.urlparse(cleaned_addr)
        if parsed.scheme not in ("https", "http") or not parsed.netloc:
            raise KeyProviderError(f"Invalid Vault address: '{addr}'. Expected https://host:port.")
        if parsed.scheme == "http" and not allow_insecure_http:
            raise KeyProviderError(
                f"Refusing insecure http:// Vault address '{addr}'. "
                "Use https:// (or set kms.options.allow_insecure_http: true for local testing only)."
            )
        if bool(client_cert) != bool(client_key):
            raise KeyProviderError(
                "Both kms.options.client_cert and kms.options.client_key must be set for mTLS."
            )

        self.addr = cleaned_addr
        self.mount = mount.strip("/")
        self.path_prefix = path_prefix.strip("/")
        self.namespace = namespace
        self._explicit_token = token
        self.token_env = token_env
        self.token_file = token_file
        self.role_id_env = role_id_env
        self.secret_id_env = secret_id_env
        self.auth_mount = auth_mount.strip("/")
        self.ca_cert = ca_cert or os.environ.get("VAULT_CACERT")
        self.client_cert = client_cert
        self.client_key = client_key
        self.key_field = key_field
        self.timeout = int(timeout)
        self._opener = opener
        self._cached_token: str | None = None

    @classmethod
    def from_options(cls, options: dict[str, Any]) -> VaultKeyProvider:
        addr = str(options.get("addr") or os.environ.get("VAULT_ADDR") or "").strip()
        if not addr:
            raise KeyProviderError(
                "Vault provider requires kms.options.addr (or VAULT_ADDR env var)."
            )
        return cls(
            addr=addr,
            mount=str(options.get("mount", "secret")),
            path_prefix=str(options.get("path_prefix", "lockdown")),
            namespace=str(options["namespace"]) if options.get("namespace") else None,
            token_env=str(options.get("token_env", "VAULT_TOKEN")),
            token_file=str(options["token_file"]) if options.get("token_file") else None,
            role_id_env=str(options["role_id_env"]) if options.get("role_id_env") else None,
            secret_id_env=str(options["secret_id_env"]) if options.get("secret_id_env") else None,
            auth_mount=str(options.get("auth_mount", "approle")),
            ca_cert=str(options["ca_cert"]) if options.get("ca_cert") else None,
            client_cert=str(options["client_cert"]) if options.get("client_cert") else None,
            client_key=str(options["client_key"]) if options.get("client_key") else None,
            key_field=str(options.get("key_field", "luks_key")),
            timeout=int(options.get("timeout", 15)),
            allow_insecure_http=bool(options.get("allow_insecure_http", False)),
        )

    def _ssl_context(self) -> ssl.SSLContext | None:
        if not self.addr.startswith("https://"):
            return None
        try:
            ctx = ssl.create_default_context(cafile=self.ca_cert if self.ca_cert else None)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            if self.client_cert and self.client_key:
                ctx.load_cert_chain(certfile=self.client_cert, keyfile=self.client_key)
            return ctx
        except (OSError, ssl.SSLError) as exc:
            raise KeyProviderError(f"Failed to configure Vault TLS/mTLS context: {exc}") from exc

    def _http_json(
        self,
        method: str,
        api_path: str,
        *,
        body: dict[str, Any] | None = None,
        token: str | None = None,
        allow_404: bool = False,
    ) -> dict[str, Any] | None:
        url = f"{self.addr}{api_path}"
        headers = {"Accept": "application/json"}
        if token:
            headers["X-Vault-Token"] = token
        if self.namespace:
            headers["X-Vault-Namespace"] = self.namespace
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"

        req = urllib.request.Request(url, data=data, headers=headers, method=method)  # noqa: S310
        try:
            if self._opener is not None:
                resp = self._opener(req, timeout=self.timeout)
            else:
                ctx = self._ssl_context()
                resp = urllib.request.urlopen(req, timeout=self.timeout, context=ctx)  # noqa: S310  # nosec B310
            with resp:
                raw = resp.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            exc.close()
            if allow_404 and exc.code == 404:
                return None
            raise KeyProviderError(
                f"Vault request failed ({method} {api_path}): HTTP {exc.code}."
            ) from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise KeyProviderError(
                f"Vault connection error ({method} {api_path}): {exc}"
            ) from exc

        if not raw.strip():
            return {}
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise KeyProviderError(f"Invalid JSON response from Vault ({api_path}).") from exc
        if not isinstance(parsed, dict):
            raise KeyProviderError(f"Unexpected Vault response payload for {api_path}.")
        return parsed

    def _resolve_token(self) -> str:
        if self._explicit_token:
            return self._explicit_token
        if self._cached_token:
            return self._cached_token

        env_token = os.environ.get(self.token_env, "").strip()
        if env_token:
            self._cached_token = env_token
            return env_token

        if self.token_file:
            try:
                tok = read_keyfile_checked(Path(self.token_file)).decode("utf-8").strip()
            except (CryptoError, UnicodeDecodeError) as exc:
                raise KeyProviderError(f"Failed to read Vault token file: {exc}") from exc
            if tok:
                self._cached_token = tok
                return tok

        if self.role_id_env and self.secret_id_env:
            role_id = os.environ.get(self.role_id_env, "").strip()
            secret_id = os.environ.get(self.secret_id_env, "").strip()
            if not role_id or not secret_id:
                raise KeyProviderError(
                    f"AppRole login requires env vars '{self.role_id_env}' and '{self.secret_id_env}'."
                )
            resp = self._http_json(
                "POST",
                f"/v1/auth/{self.auth_mount}/login",
                body={"role_id": role_id, "secret_id": secret_id},
            )
            auth = resp.get("auth") if isinstance(resp, dict) else None
            client_token = auth.get("client_token") if isinstance(auth, dict) else None
            if not isinstance(client_token, str) or not client_token:
                raise KeyProviderError("Vault AppRole login succeeded without returning client_token.")
            self._cached_token = client_token
            return client_token

        raise KeyProviderError(
            f"No Vault token available. Set {self.token_env}, kms.options.token_file, "
            "or AppRole role_id_env/secret_id_env."
        )

    def _secret_api_path(self, instance_name: str) -> str:
        prefix = f"{self.path_prefix}/" if self.path_prefix else ""
        return f"/v1/{self.mount}/data/{prefix}{instance_name}"

    def get_key(self, instance_name: str, *, create: bool = False) -> bytes:
        token = self._resolve_token()
        api_path = self._secret_api_path(instance_name)
        resp = self._http_json("GET", api_path, token=token, allow_404=True)
        if resp is None:
            if create:
                generated = generate_passphrase(48).encode("utf-8")
                self.store_key(instance_name, generated)
                return generated
            raise KeyProviderError(
                f"Secret not found in Vault at '{self.mount}/{self.path_prefix}/{instance_name}'."
            )

        outer = resp.get("data")
        inner = outer.get("data") if isinstance(outer, dict) else None
        if not isinstance(inner, dict) or self.key_field not in inner:
            raise KeyProviderError(
                f"Vault secret at {api_path} is missing expected field '{self.key_field}'."
            )

        raw_val = inner[self.key_field]
        if not isinstance(raw_val, str) or not raw_val:
            raise KeyProviderError(f"Vault field '{self.key_field}' must be a non-empty string.")
        encoding = str(inner.get("encoding", "utf8")).lower()
        if encoding == "base64":
            try:
                return base64.b64decode(raw_val.encode("ascii"), validate=True)
            except Exception as exc:
                raise KeyProviderError("Vault key field is not valid base64.") from exc
        return raw_val.encode("utf-8")

    def store_key(self, instance_name: str, key: bytes) -> None:
        if not key:
            raise KeyProviderError("Refusing to store empty key in Vault.")
        token = self._resolve_token()
        api_path = self._secret_api_path(instance_name)
        payload = {
            "data": {
                self.key_field: base64.b64encode(key).decode("ascii"),
                "encoding": "base64",
            }
        }
        self._http_json("POST", api_path, body=payload, token=token)

    def describe(self) -> str:
        tls_mode = "mTLS" if self.client_cert else ("TLS" if self.addr.startswith("https://") else "HTTP")
        return f"vault ({self.addr}, kv2={self.mount}/{self.path_prefix}, {tls_mode})"
