"""Shared fake CommandRunner and helpers for Lockdown unit tests."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from lockdown.errors import CommandError
from lockdown.system import CommandResult


@dataclass
class RecordedCall:
    argv: list[str]
    input_bytes: bytes | None
    sensitive_input: bool


class FakeCommandRunner:
    """In-memory CommandRunner capturing argv/stdin without touching the host."""

    def __init__(
        self,
        *,
        dry_run: bool = False,
        handler: Callable[[list[str], bytes | None], CommandResult | None] | None = None,
    ) -> None:
        self.dry_run = dry_run
        self._handler = handler
        self.calls: list[RecordedCall] = []

    @property
    def commands(self) -> list[list[str]]:
        return [c.argv for c in self.calls]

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
        argv = [str(x) for x in command]
        effective_input = stdin_path.read_bytes() if stdin_path is not None and not self.dry_run else input_bytes
        self.calls.append(
            RecordedCall(argv=argv, input_bytes=effective_input, sensitive_input=sensitive_input)
        )
        if self.dry_run:
            return CommandResult(command=tuple(argv), returncode=0, dry_run=True)

        result = self._handler(argv, effective_input) if self._handler is not None else None
        if result is None:
            result = CommandResult(command=tuple(argv), returncode=0)

        if stdout_path is not None and result.returncode == 0:
            stdout_path.parent.mkdir(parents=True, exist_ok=True)
            stdout_path.write_bytes(result.stdout.encode("utf-8"))

        if check and result.returncode != 0:
            raise CommandError(argv, result.returncode, stderr=result.stderr, stdout=result.stdout)
        return result
