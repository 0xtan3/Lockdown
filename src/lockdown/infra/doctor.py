"""Host prerequisite and security-posture diagnostics (`lockdown doctor`)."""

from __future__ import annotations

import datetime as dt
import stat
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa

from lockdown.config import LockdownConfig
from lockdown.system import CommandRunner, is_root, which


@dataclass(frozen=True)
class CheckResult:
    """Single diagnostic line displayed by `lockdown doctor`."""

    name: str
    status: Literal["ok", "warn", "fail"]
    detail: str
    remediation: str = ""


def _check_binary(
    name: str,
    binary: str,
    *,
    required: bool,
    remediation: str,
) -> CheckResult:
    path = which(binary)
    if path:
        return CheckResult(name=name, status="ok", detail=path)
    return CheckResult(
        name=name,
        status="fail" if required else "warn",
        detail=f"{binary} not found",
        remediation=remediation,
    )


def _check_dm_crypt() -> CheckResult:
    sys_mod = Path("/sys/module/dm_crypt")
    if sys_mod.is_dir():
        return CheckResult(name="kernel dm_crypt", status="ok", detail="module loaded")
    proc_mods = Path("/proc/modules")
    if proc_mods.is_file():
        content = proc_mods.read_text(encoding="utf-8", errors="replace")
        if any(line.startswith("dm_crypt ") for line in content.splitlines()):
            return CheckResult(name="kernel dm_crypt", status="ok", detail="module loaded")
    return CheckResult(
        name="kernel dm_crypt",
        status="warn",
        detail="dm_crypt module not currently loaded",
        remediation="Run `sudo modprobe dm_crypt` (requires privileged host kernel).",
    )


def run_doctor(
    runner: CommandRunner,
    config: LockdownConfig | None = None,
) -> list[CheckResult]:
    """Run non-destructive environment and config security checks."""
    results: list[CheckResult] = []

    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    if sys.version_info >= (3, 11):
        results.append(CheckResult(name="python", status="ok", detail=py_ver))
    else:
        results.append(
            CheckResult(
                name="python",
                status="fail",
                detail=f"{py_ver} (need >= 3.11)",
                remediation="Install Python 3.11 or newer.",
            )
        )

    if is_root():
        results.append(CheckResult(name="privileges", status="ok", detail="running as root"))
    else:
        results.append(
            CheckResult(
                name="privileges",
                status="warn",
                detail="non-root user",
                remediation="Re-run mutating commands with `sudo lockdown ...`.",
            )
        )

    results.append(
        _check_binary(
            "cryptsetup",
            "cryptsetup",
            required=True,
            remediation="Install via `sudo apt install cryptsetup` or `sudo dnf install cryptsetup`.",
        )
    )
    results.append(
        _check_binary(
            "losetup",
            "losetup",
            required=True,
            remediation="Install `util-linux`.",
        )
    )
    results.append(
        _check_binary(
            "mkfs.ext4",
            "mkfs.ext4",
            required=True,
            remediation="Install `e2fsprogs`.",
        )
    )
    results.append(
        _check_binary(
            "rsync",
            "rsync",
            required=True,
            remediation="Install via `sudo apt install rsync` or `sudo dnf install rsync`.",
        )
    )
    results.append(
        _check_binary(
            "systemctl",
            "systemctl",
            required=False,
            remediation="Required only for systemd mount ordering units.",
        )
    )
    results.append(
        _check_binary(
            "docker",
            "docker",
            required=False,
            remediation="Optional; required only when running `docker compose` stacks.",
        )
    )
    results.append(_check_dm_crypt())

    if config is not None:
        for inst in config.instances:
            if inst.volume.filesystem == "xfs":
                results.append(
                    _check_binary(
                        f"mkfs.xfs ({inst.name})",
                        "mkfs.xfs",
                        required=True,
                        remediation="Install `xfsprogs`.",
                    )
                )
            if inst.kms.provider == "keyfile" and inst.kms.keyfile_path:
                kp = Path(inst.kms.keyfile_path)
                if kp.is_file():
                    mode = stat.S_IMODE(kp.stat().st_mode)
                    if mode & 0o077:
                        results.append(
                            CheckResult(
                                name=f"keyfile ({inst.name})",
                                status="fail",
                                detail=f"insecure mode {oct(mode)} on {kp}",
                                remediation=f"Run `sudo chmod 600 {kp}`.",
                            )
                        )
                    else:
                        results.append(
                            CheckResult(
                                name=f"keyfile ({inst.name})",
                                status="ok",
                                detail=f"{kp} (mode {oct(mode)})",
                            )
                        )
                else:
                    results.append(
                        CheckResult(
                            name=f"keyfile ({inst.name})",
                            status="warn",
                            detail=f"{kp} not created yet (will be generated on setup)",
                        )
                    )
            if inst.service.engine == "postgresql":
                results.append(
                    _check_binary(
                        f"pg_isready ({inst.name})",
                        "pg_isready",
                        required=False,
                        remediation="Install `postgresql-client` or set `install_packages: true`.",
                    )
                )
            elif inst.service.engine == "mongodb":
                results.append(
                    _check_binary(
                        f"mongosh ({inst.name})",
                        "mongosh",
                        required=False,
                        remediation="Install MongoDB shell (`mongosh`) for health checks.",
                    )
                )
            elif inst.service.engine == "mysql":
                results.append(
                    _check_binary(
                        f"mysqladmin ({inst.name})",
                        "mysqladmin",
                        required=False,
                        remediation="Install `mysql-client` or `mariadb-client`.",
                    )
                )
            elif inst.service.engine == "redis":
                results.append(
                    _check_binary(
                        f"redis-cli ({inst.name})",
                        "redis-cli",
                        required=False,
                        remediation="Install `redis-tools` for native health checks and snapshots.",
                    )
                )
            elif inst.service.engine == "qdrant":
                results.append(
                    _check_binary(
                        f"curl ({inst.name})",
                        "curl",
                        required=False,
                        remediation="Install `curl` for Qdrant `/healthz` checks.",
                    )
                )
            elif inst.service.engine == "supabase":
                results.append(
                    _check_binary(
                        f"docker ({inst.name})",
                        "docker",
                        required=True,
                        remediation="Install Docker + Docker Compose plugin for self-hosted Supabase.",
                    )
                )
                results.append(
                    _check_binary(
                        f"pg_isready ({inst.name})",
                        "pg_isready",
                        required=False,
                        remediation="Optional when using `docker compose exec db pg_isready`.",
                    )
                )

            if inst.backup and inst.backup.public_cert_path:
                cert_path = Path(inst.backup.public_cert_path)
                if not cert_path.is_file():
                    results.append(
                        CheckResult(
                            name=f"backup cert ({inst.name})",
                            status="fail",
                            detail=f"{cert_path} not found",
                            remediation=f"Generate one with `lockdown generate-cert --cert {cert_path} --key <offline-key.pem>`.",
                        )
                    )
                else:
                    try:
                        cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
                        pub = cert.public_key()
                        now = dt.datetime.now(dt.UTC)
                        if not isinstance(pub, rsa.RSAPublicKey) or pub.key_size < 2048:
                            results.append(
                                CheckResult(
                                    name=f"backup cert ({inst.name})",
                                    status="fail",
                                    detail="must be RSA >= 2048 bits",
                                    remediation="Regenerate with `lockdown generate-cert --key-size 4096`.",
                                )
                            )
                        elif now > cert.not_valid_after_utc:
                            results.append(
                                CheckResult(
                                    name=f"backup cert ({inst.name})",
                                    status="fail",
                                    detail=f"expired on {cert.not_valid_after_utc.date().isoformat()}",
                                    remediation="Generate a new certificate and update backup.public_cert_path.",
                                )
                            )
                        elif (cert.not_valid_after_utc - now).days < 30:
                            results.append(
                                CheckResult(
                                    name=f"backup cert ({inst.name})",
                                    status="warn",
                                    detail=f"expires soon ({cert.not_valid_after_utc.date().isoformat()})",
                                    remediation="Rotate backup certificate before expiration.",
                                )
                            )
                        else:
                            results.append(
                                CheckResult(
                                    name=f"backup cert ({inst.name})",
                                    status="ok",
                                    detail=f"RSA-{pub.key_size}, valid until {cert.not_valid_after_utc.date().isoformat()}",
                                )
                            )
                    except Exception as exc:
                        results.append(
                            CheckResult(
                                name=f"backup cert ({inst.name})",
                                status="fail",
                                detail=f"invalid PEM cert: {exc}",
                                remediation="Provide a valid PEM-encoded X.509 certificate.",
                            )
                        )

            if inst.backup and inst.backup.private_key_path:
                pk_path = Path(inst.backup.private_key_path)
                if pk_path.exists():
                    results.append(
                        CheckResult(
                            name=f"backup key ({inst.name})",
                            status="warn",
                            detail=f"private key present on DB host ({pk_path})",
                            remediation="Keep the backup private key off-host for true encrypt-only protection.",
                        )
                    )

    return results
