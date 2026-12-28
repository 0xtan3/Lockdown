"""CSPRNG key generation and atomic 0600 keyfile I/O."""

from __future__ import annotations

import os
import secrets
import stat
import string
import tempfile
from pathlib import Path

from lockdown.errors import CryptoError

# Excludes whitespace and control chars so keys copy cleanly over stdin/prompts.
_PASSPHRASE_ALPHABET = string.ascii_letters + string.digits + "!@#$%^&*()-_=+[]{}.,:;?~"


def generate_passphrase(length: int = 40) -> str:
    if length < 16:
        raise ValueError("Passphrase length must be at least 16 characters.")
    return "".join(secrets.choice(_PASSPHRASE_ALPHABET) for _ in range(length))


def generate_key_bytes(num_bytes: int = 64) -> bytes:
    if num_bytes < 32:
        raise ValueError("Key size must be at least 32 bytes.")
    return secrets.token_bytes(num_bytes)


def secure_unlink(path: Path) -> None:
    """Overwrite a temporary secret file with zeros before unlinking it."""
    try:
        if path.is_file():
            size = path.stat().st_size
            with open(path, "r+b") as fh:
                fh.write(b"\x00" * size)
                fh.flush()
                os.fsync(fh.fileno())
    except OSError:
        pass
    finally:
        path.unlink(missing_ok=True)


def write_keyfile_atomic(path: Path, data: bytes, *, overwrite: bool = False) -> None:
    if not data:
        raise CryptoError("Refusing to write empty key material.")
    path.parent.mkdir(parents=True, exist_ok=True)

    if not overwrite:
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError as exc:
            raise CryptoError(f"Keyfile already exists: {path}") from exc
        try:
            os.fchmod(fd, 0o600)
            os.write(fd, data)
            os.fsync(fd)
        except Exception:
            os.close(fd)
            path.unlink(missing_ok=True)
            raise
        os.close(fd)
        return

    fd, tmp_name = tempfile.mkstemp(prefix=".lockdown-key-", dir=path.parent)
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, data)
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp_path, path)
    except Exception:
        if fd >= 0:
            os.close(fd)
        tmp_path.unlink(missing_ok=True)
        raise


def read_keyfile_checked(path: Path, *, enforce_permissions: bool = True) -> bytes:
    if path.is_symlink():
        raise CryptoError(f"Refusing to read symlinked keyfile: {path}")
    if not path.is_file():
        raise CryptoError(f"Keyfile not found: {path}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise CryptoError(f"Failed to open keyfile {path}: {exc}") from exc
    try:
        st = os.fstat(fd)
        mode = stat.S_IMODE(st.st_mode)
        if enforce_permissions and (mode & 0o077) != 0:
            raise CryptoError(
                f"Insecure permissions ({oct(mode)}) on keyfile {path}. "
                "Run `chmod 600` to restrict access to owner only."
            )
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            data = fh.read()
    finally:
        if fd >= 0:
            os.close(fd)
    if not data:
        raise CryptoError(f"Keyfile is empty: {path}")
    return data
