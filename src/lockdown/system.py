"""Safe subprocess execution and Linux host inspection helpers."""

from __future__ import annotations

import grp
import os
import pwd
import shutil
import subprocess
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from lockdown.errors import CommandError, PrerequisiteError


@dataclass(frozen=True)
class CommandResult:
    """Captured outcome of a single system command execution."""

    command: tuple[str, ...]
    returncode: int
    stdout: str = ""
    stderr: str = ""
    dry_run: bool = False


class CommandRunner(Protocol):
    """Protocol abstracting external command execution for testability."""

    dry_run: bool

    def run(
        self,
        command: Sequence[str],
        *,
        input_bytes: bytes | None = None,
        stdout_path: Path | None = None,
        stdin_path: Path | None = None,
        check: bool = True,
        env: Mapping[str, str] | None = None,
        cwd: Path | None = None,
        sensitive_input: bool = False,
    ) -> CommandResult: ...


class SubprocessRunner:
    """Production command runner executing argv lists with shell=False."""

    def __init__(
        self,
        *,
        dry_run: bool = False,
        on_command: Callable[[str], None] | None = None,
    ) -> None:
        self.dry_run = dry_run
        self._on_command = on_command

    def run(
        self,
        command: Sequence[str],
        *,
        input_bytes: bytes | None = None,
        stdout_path: Path | None = None,
        stdin_path: Path | None = None,
        check: bool = True,
        env: Mapping[str, str] | None = None,
        cwd: Path | None = None,
        sensitive_input: bool = False,
    ) -> CommandResult:
        argv = [str(part) for part in command]
        if not argv:
            raise ValueError("Command cannot be empty.")
        if input_bytes is not None and stdin_path is not None:
            raise ValueError("Specify at most one of input_bytes or stdin_path.")

        display = " ".join(argv)
        if sensitive_input and input_bytes is not None:
            display = f"{display} <stdin: [REDACTED]>"
        elif stdin_path is not None:
            display = f"{display} < {stdin_path}"
        if stdout_path is not None:
            display = f"{display} > {stdout_path}"

        if self._on_command is not None:
            prefix = "[dry-run] " if self.dry_run else ""
            self._on_command(f"{prefix}{display}")

        if self.dry_run:
            return CommandResult(command=tuple(argv), returncode=0, stdout="", stderr="", dry_run=True)

        full_env = None
        if env is not None:
            full_env = os.environ.copy()
            full_env.update(env)

        in_fh = None
        out_fh = None
        try:
            if stdin_path is not None:
                in_fh = open(stdin_path, "rb")
            if stdout_path is not None:
                stdout_path.parent.mkdir(parents=True, exist_ok=True)
                fd = os.open(stdout_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                os.fchmod(fd, 0o600)
                out_fh = os.fdopen(fd, "wb")

            proc = subprocess.run(
                argv,
                input=input_bytes if in_fh is None else None,
                stdin=in_fh if in_fh is not None else None,
                stdout=out_fh if out_fh is not None else subprocess.PIPE,
                stderr=subprocess.PIPE,
                shell=False,
                check=False,
                env=full_env,
                cwd=str(cwd) if cwd is not None else None,
            )
        except FileNotFoundError as exc:
            raise PrerequisiteError(f"Required executable not found: {argv[0]}") from exc
        except PermissionError as exc:
            raise PrerequisiteError(f"Permission denied executing: {argv[0]}") from exc
        finally:
            if in_fh is not None:
                in_fh.close()
            if out_fh is not None:
                out_fh.close()

        stdout = proc.stdout.decode("utf-8", errors="replace") if proc.stdout else ""
        stderr = proc.stderr.decode("utf-8", errors="replace") if proc.stderr else ""
        if sensitive_input and input_bytes is not None:
            try:
                secret_text = input_bytes.decode("utf-8", errors="ignore")
                if secret_text:
                    stdout = stdout.replace(secret_text, "[REDACTED]")
                    stderr = stderr.replace(secret_text, "[REDACTED]")
            except Exception:
                pass

        result = CommandResult(
            command=tuple(argv),
            returncode=proc.returncode,
            stdout=stdout,
            stderr=stderr,
        )
        if check and result.returncode != 0:
            raise CommandError(argv, result.returncode, stderr=stderr, stdout=stdout)
        return result


def is_root() -> bool:
    """Return True if the current process runs with effective UID 0."""
    return hasattr(os, "geteuid") and os.geteuid() == 0


def require_root(*, dry_run: bool = False, action: str = "This operation") -> None:
    """Ensure root privileges unless executing in dry-run mode."""
    if dry_run:
        return
    if not is_root():
        raise PrerequisiteError(f"{action} requires root privileges. Re-run with sudo.")


def which(executable: str) -> str | None:
    """Locate an executable on PATH, including standard sbin directories."""
    found = shutil.which(executable)
    if found:
        return found
    for extra_dir in ("/usr/sbin", "/sbin"):
        candidate = Path(extra_dir) / executable
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return None


def detect_os_family(os_release_path: Path = Path("/etc/os-release")) -> str:
    """Classify the Linux distro family from /etc/os-release."""
    if not os_release_path.is_file():
        return "unknown"
    values: dict[str, str] = {}
    for line in os_release_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        values[k] = v.strip().strip('"').strip("'")
    haystack = " ".join([values.get("ID", ""), values.get("ID_LIKE", "")]).lower()
    if any(tok in haystack for tok in ("debian", "ubuntu", "mint", "kali")):
        return "debian"
    if any(tok in haystack for tok in ("rhel", "centos", "fedora", "rocky", "almalinux", "amzn")):
        return "rhel"
    return "unknown"


def fs_free_bytes(path: Path) -> int:
    """Return available bytes on the filesystem containing the nearest existing parent."""
    target = path
    while not target.exists() and target != target.parent:
        target = target.parent
    usage = shutil.disk_usage(target)
    return usage.free


def is_mounted(mount_point: Path, mounts_file: Path = Path("/proc/mounts")) -> bool:
    """Check whether mount_point is currently listed as an active mount."""
    target = str(mount_point.resolve()) if mount_point.exists() else str(mount_point)
    if not mounts_file.is_file():
        return False
    for line in mounts_file.read_text(encoding="utf-8", errors="replace").splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1] == target:
            return True
    return False


def mounted_devices(mounts_file: Path = Path("/proc/mounts")) -> dict[str, str]:
    """Return a mapping of mounted source device paths to mount targets."""
    mapping: dict[str, str] = {}
    if not mounts_file.is_file():
        return mapping
    for line in mounts_file.read_text(encoding="utf-8", errors="replace").splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0].startswith("/dev/"):
            mapping[parts[0]] = parts[1]
    return mapping


def _device_matches_or_is_parent(candidate: str, mounted_src: str) -> bool:
    if mounted_src == candidate:
        return True
    if not mounted_src.startswith(candidate):
        return False
    suffix = mounted_src[len(candidate):]
    # Avoid matching /dev/sda10 when checking /dev/sda1.
    if candidate[-1].isdigit():
        return suffix.startswith("p") and suffix[1:].isdigit()
    return suffix.isdigit() or (suffix.startswith("p") and suffix[1:].isdigit())


def is_os_root_device(device: Path, mounts_file: Path = Path("/proc/mounts")) -> bool:
    """Return True if device (or any partition on it) backs critical OS mounts."""
    dev_str = str(device)
    dev_resolved = str(device.resolve()) if device.exists() else dev_str
    critical_mounts = {"/", "/boot", "/boot/efi", "/usr", "/var", "/etc"}
    for src, target in mounted_devices(mounts_file).items():
        if target not in critical_mounts:
            continue
        if _device_matches_or_is_parent(dev_str, src) or _device_matches_or_is_parent(
            dev_resolved, src
        ):
            return True
    return False


def resolve_uid_gid(user: str | None, group: str | None) -> tuple[int | None, int | None]:
    """Resolve user/group names to numeric IDs, raising PrerequisiteError if missing."""
    uid = None
    gid = None
    if user:
        try:
            uid = pwd.getpwnam(user).pw_uid
        except KeyError as exc:
            raise PrerequisiteError(f"System user does not exist: {user}") from exc
    if group:
        try:
            gid = grp.getgrnam(group).gr_gid
        except KeyError as exc:
            raise PrerequisiteError(f"System group does not exist: {group}") from exc
    return uid, gid


def parse_size_bytes(size: str) -> int:
    """Parse human-readable sizes like '10G', '512M', '1TiB' into bytes."""
    raw = size.strip().upper()
    if not raw:
        raise ValueError("Size cannot be empty.")

    units = [
        ("TIB", 1024**4),
        ("TB", 1024**4),
        ("T", 1024**4),
        ("GIB", 1024**3),
        ("GB", 1024**3),
        ("G", 1024**3),
        ("MIB", 1024**2),
        ("MB", 1024**2),
        ("M", 1024**2),
        ("KIB", 1024),
        ("KB", 1024),
        ("K", 1024),
        ("B", 1),
    ]
    for suffix, multiplier in units:
        if raw.endswith(suffix):
            num_str = raw[: -len(suffix)].strip()
            break
    else:
        num_str = raw
        multiplier = 1

    try:
        value = int(num_str)
    except ValueError as exc:
        raise ValueError(f"Invalid size specification: '{size}'. Use formats like '10G' or '512M'.") from exc
    if value <= 0:
        raise ValueError(f"Size must be positive, got '{size}'.")
    return value * multiplier


def format_bytes(num_bytes: int | None) -> str:
    """Format byte count into a compact human-readable string."""
    if num_bytes is None:
        return "-"
    value = float(num_bytes)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if value < 1024.0 or unit == "TiB":
            return f"{value:.1f} {unit}" if unit != "B" else f"{int(value)} B"
        value /= 1024.0
    return f"{num_bytes} B"


def directory_stats(path: Path) -> tuple[int, int]:
    """Return (file_count, total_bytes) across all regular files under path."""
    count = 0
    total = 0
    for root, _dirs, files in os.walk(path):
        for fname in files:
            fpath = Path(root) / fname
            try:
                st = fpath.lstat()
            except OSError:
                continue
            if not os.path.islink(fpath):
                count += 1
                total += st.st_size
    return count, total
