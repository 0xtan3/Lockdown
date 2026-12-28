"""Pydantic v2 declarative configuration schema for Lockdown v2.0."""

from __future__ import annotations

import os
import re
import stat
from pathlib import Path, PurePosixPath
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from lockdown.errors import ConfigError
from lockdown.system import is_root, parse_size_bytes

_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,47}$")
_MIN_VOLUME_BYTES = 32 * 1024 * 1024  # 32 MiB minimum for LUKS2 header + filesystem

FORBIDDEN_MOUNT_POINTS = frozenset(
    {
        "/",
        "/bin",
        "/boot",
        "/dev",
        "/etc",
        "/home",
        "/lib",
        "/lib64",
        "/opt",
        "/proc",
        "/root",
        "/run",
        "/sbin",
        "/sys",
        "/tmp",  # nosec B108 # noqa: S108 (denylist entry)
        "/usr",
        "/var",
    }
)


def _validate_abs_path(value: str, *, field_name: str = "path") -> str:
    if not value:
        raise ValueError(f"{field_name} cannot be empty.")
    p = PurePosixPath(value)
    if not p.is_absolute():
        raise ValueError(f"{field_name} must be an absolute path, got '{value}'.")
    if ".." in p.parts:
        raise ValueError(f"{field_name} must not contain '..' traversal segments: '{value}'.")
    normalized = str(p)
    return normalized


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class VolumeConfig(_StrictModel):
    """LUKS2 backing storage and mount configuration."""

    mode: Literal["loop", "block"] = "loop"
    image_path: str | None = None
    device: str | None = None
    size: str | None = "10G"
    sparse: bool = False
    mount_point: str
    mapper_name: str | None = None
    filesystem: Literal["ext4", "xfs"] = "ext4"
    mount_options: str = "defaults,nodev,nosuid"
    cipher: str = "aes-xts-plain64"
    key_size: Literal[256, 512] = 512
    hash: Literal["sha256", "sha512"] = "sha256"
    pbkdf: Literal["argon2id", "argon2i", "pbkdf2"] = "argon2id"
    header_backup_dir: str = "/var/lib/lockdown/headers"

    @field_validator("mount_point")
    @classmethod
    def validate_mount_point(cls, value: str) -> str:
        normalized = _validate_abs_path(value, field_name="mount_point")
        if normalized in FORBIDDEN_MOUNT_POINTS:
            raise ValueError(
                f"mount_point '{normalized}' is a protected system directory and cannot be used."
            )
        return normalized

    @field_validator("image_path", "header_backup_dir")
    @classmethod
    def validate_optional_abs_path(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _validate_abs_path(value, field_name="path")

    @field_validator("device")
    @classmethod
    def validate_device(cls, value: str | None) -> str | None:
        if value is None:
            return None
        normalized = _validate_abs_path(value, field_name="device")
        if not normalized.startswith("/dev/"):
            raise ValueError(f"Block device path must live under /dev/, got '{value}'.")
        return normalized

    @field_validator("mapper_name")
    @classmethod
    def validate_mapper_name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if not _SLUG_RE.match(value):
            raise ValueError(
                f"mapper_name '{value}' must match ^[a-z0-9][a-z0-9_-]{{0,47}}$."
            )
        return value

    @field_validator("size")
    @classmethod
    def validate_size(cls, value: str | None) -> str | None:
        if value is None:
            return None
        size_bytes = parse_size_bytes(value)
        if size_bytes < _MIN_VOLUME_BYTES:
            raise ValueError(
                f"Volume size '{value}' is too small; minimum is 32M for LUKS2 + filesystem."
            )
        return value

    @field_validator("cipher")
    @classmethod
    def validate_cipher(cls, value: str) -> str:
        if not re.match(r"^[a-z0-9-]+$", value):
            raise ValueError(f"Invalid cipher specification: '{value}'.")
        return value

    @model_validator(mode="after")
    def validate_mode_fields(self) -> VolumeConfig:
        if self.mode == "loop":
            if not self.image_path:
                raise ValueError("image_path is required when volume.mode is 'loop'.")
            if not self.size:
                raise ValueError("size is required when volume.mode is 'loop'.")
            if self.device is not None:
                raise ValueError("device must not be set when volume.mode is 'loop'.")
        else:
            if not self.device:
                raise ValueError("device is required when volume.mode is 'block'.")
            if self.image_path is not None:
                raise ValueError("image_path must not be set when volume.mode is 'block'.")
        return self

    def size_bytes(self) -> int:
        """Return configured loop image size in bytes."""
        if not self.size:
            raise ConfigError("No volume size configured.")
        return parse_size_bytes(self.size)


class KmsConfig(_StrictModel):
    """Key provider configuration."""

    provider: Literal[
        "prompt",
        "keyfile",
        "vault",
        "aws-kms",
        "gcp-kms",
        "azure-kv",
        "tpm2",
    ] = "prompt"
    keyfile_path: str | None = None
    options: dict[str, Any] = Field(default_factory=dict)

    @field_validator("keyfile_path")
    @classmethod
    def validate_keyfile_path(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _validate_abs_path(value, field_name="keyfile_path")

    @model_validator(mode="after")
    def validate_provider_fields(self) -> KmsConfig:
        if self.provider == "keyfile" and not self.keyfile_path:
            raise ValueError("keyfile_path is required when kms.provider is 'keyfile'.")
        return self


class BackupConfig(_StrictModel):
    """Encrypted logical backup and optional remote transfer settings."""

    directory: str = "/var/backups/lockdown"
    public_cert_path: str | None = None
    private_key_path: str | None = None
    remote_user: str | None = None
    remote_host: str | None = None
    remote_path: str | None = None
    ssh_identity_file: str | None = None
    retention_count: int = Field(default=7, ge=1, le=3650)

    @field_validator("directory", "public_cert_path", "private_key_path", "ssh_identity_file")
    @classmethod
    def validate_paths(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _validate_abs_path(value, field_name="backup path")

    @field_validator("remote_path")
    @classmethod
    def validate_remote_path(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if ".." in PurePosixPath(value).parts:
            raise ValueError(f"remote_path must not contain '..': '{value}'.")
        return value

    @model_validator(mode="after")
    def validate_remote_triplet(self) -> BackupConfig:
        triplet = [self.remote_user, self.remote_host, self.remote_path]
        if any(triplet) and not all(triplet):
            raise ValueError(
                "remote_user, remote_host, and remote_path must all be set together."
            )
        return self

    @property
    def remote_enabled(self) -> bool:
        return bool(self.remote_user and self.remote_host and self.remote_path)


class ServiceConfig(_StrictModel):
    """Database or custom service configuration attached to an encrypted volume."""

    engine: Literal["postgresql", "mongodb", "mysql", "supabase", "redis", "qdrant", "generic"]
    install_packages: bool = False
    version: str | None = None
    service_name: str | None = None
    source_data_dir: str | None = None
    config_path: str | None = None
    user: str | None = None
    group: str | None = None
    port: int | None = Field(default=None, ge=1, le=65535)
    data_subdir: str | None = None
    container_data_dir: str | None = None
    options: dict[str, Any] = Field(default_factory=dict)

    @field_validator("source_data_dir", "config_path", "container_data_dir")
    @classmethod
    def validate_service_paths(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _validate_abs_path(value, field_name="service path")

    @field_validator("data_subdir")
    @classmethod
    def validate_subdir(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if value.startswith("/") or ".." in PurePosixPath(value).parts or not _SLUG_RE.match(value):
            raise ValueError(
                f"data_subdir '{value}' must be a simple directory name matching "
                "^[a-z0-9][a-z0-9_-]{0,47}$."
            )
        return value


class InstanceConfig(_StrictModel):
    """A single encrypted database/service instance."""

    name: str
    volume: VolumeConfig
    kms: KmsConfig = Field(default_factory=KmsConfig)
    service: ServiceConfig
    backup: BackupConfig | None = None
    enable_systemd: bool = True

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        if not _SLUG_RE.match(value):
            raise ValueError(
                f"Instance name '{value}' must match ^[a-z0-9][a-z0-9_-]{{0,47}}$."
            )
        return value

    @model_validator(mode="after")
    def default_mapper_name(self) -> InstanceConfig:
        if self.volume.mapper_name is None:
            self.volume.mapper_name = f"lockdown-{self.name}"
        return self

    @property
    def mapper_name(self) -> str:
        return self.volume.mapper_name or f"lockdown-{self.name}"


class LockdownConfig(_StrictModel):
    """Top-level lockdown.yaml document."""

    version: Literal[2] = 2
    instances: list[InstanceConfig] = Field(min_length=1)

    @model_validator(mode="after")
    def validate_uniqueness(self) -> LockdownConfig:
        seen_names: set[str] = set()
        seen_mounts: set[str] = set()
        seen_mappers: set[str] = set()
        seen_backings: set[str] = set()

        for inst in self.instances:
            if inst.name in seen_names:
                raise ValueError(f"Duplicate instance name: '{inst.name}'.")
            seen_names.add(inst.name)

            if inst.volume.mount_point in seen_mounts:
                raise ValueError(f"Duplicate mount_point: '{inst.volume.mount_point}'.")
            seen_mounts.add(inst.volume.mount_point)

            if inst.mapper_name in seen_mappers:
                raise ValueError(f"Duplicate mapper_name: '{inst.mapper_name}'.")
            seen_mappers.add(inst.mapper_name)

            backing = inst.volume.image_path if inst.volume.mode == "loop" else inst.volume.device
            if backing:
                if backing in seen_backings:
                    raise ValueError(f"Duplicate volume backing path: '{backing}'.")
                seen_backings.add(backing)

        return self

    def get_instance(self, name: str | None = None) -> InstanceConfig:
        """Select a single instance by name (or the sole instance when name is omitted)."""
        if name is None:
            if len(self.instances) == 1:
                return self.instances[0]
            choices = ", ".join(inst.name for inst in self.instances)
            raise ConfigError(
                f"Multiple instances configured ({choices}). Specify one with --instance."
            )
        for inst in self.instances:
            if inst.name == name:
                return inst
        choices = ", ".join(inst.name for inst in self.instances)
        raise ConfigError(f"Unknown instance '{name}'. Available instances: {choices}.")

    def select_instances(self, name: str | None = None) -> list[InstanceConfig]:
        """Return matching instance as a 1-element list, or all instances if name is None."""
        if name is None:
            return list(self.instances)
        return [self.get_instance(name)]


def audit_config_file(path: Path) -> tuple[list[str], list[str]]:
    """Return (errors, warnings) for config file symlink/ownership/mode risks."""
    errors: list[str] = []
    warnings: list[str] = []
    if path.is_symlink():
        errors.append(f"Config file '{path}' is a symlink; refusing to follow it as root.")
        return errors, warnings
    if not path.is_file():
        return errors, warnings
    st = path.stat()
    mode = stat.S_IMODE(st.st_mode)
    if mode & 0o022:
        errors.append(
            f"Config file '{path}' is group/world-writable (mode {oct(mode)}). "
            f"Run `chmod 600 {path}` (or `640`/`644`)."
        )
    if st.st_uid != 0:
        warnings.append(
            f"Config file '{path}' is owned by UID {st.st_uid} (not root). "
            "Prefer `sudo chown root:root` for production hosts."
        )
    return errors, warnings


def load_config(path: Path, *, allow_insecure_config: bool = False) -> LockdownConfig:
    """Load and strictly validate a Lockdown YAML configuration file."""
    if not allow_insecure_config and is_root():
        cfg_errors, _warnings = audit_config_file(path)
        if cfg_errors:
            raise ConfigError(
                "Insecure configuration file:\n"
                + "\n".join(f"  - {err}" for err in cfg_errors)
                + "\nPass --allow-insecure-config only if you understand the privilege risk."
            )
    if not path.is_file():
        raise ConfigError(f"Configuration file not found: {path}")
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ConfigError(f"Invalid YAML in {path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise ConfigError(f"Configuration root in {path} must be a YAML mapping.")
    try:
        return LockdownConfig.model_validate(raw)
    except ValidationError as exc:
        lines = []
        for err in exc.errors():
            loc = ".".join(str(part) for part in err["loc"])
            lines.append(f"  - {loc or 'config'}: {err['msg']}")
        raise ConfigError(f"Invalid configuration in {path}:\n" + "\n".join(lines)) from exc


def dump_config(config: LockdownConfig, path: Path) -> None:
    """Serialize a validated LockdownConfig cleanly to YAML."""
    payload = config.model_dump(mode="json", exclude_none=True)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(payload, sort_keys=False, default_flow_style=False), encoding="utf-8")
