"""Jinja2 renderer and installer for systemd unlock/mount ordering units."""

from __future__ import annotations

import shutil
import sys
from dataclasses import dataclass
from pathlib import Path

from jinja2 import Environment, PackageLoader, StrictUndefined, select_autoescape

from lockdown.config import InstanceConfig
from lockdown.system import CommandRunner


def _jinja_env() -> Environment:
    return Environment(
        loader=PackageLoader("lockdown", "templates"),
        undefined=StrictUndefined,
        autoescape=select_autoescape(["html", "xml"]),
        keep_trailing_newline=True,
    )


def mount_unit_name(instance_name: str) -> str:
    return f"lockdown-mount-{instance_name}.service"


@dataclass(frozen=True)
class SystemdUnits:
    """Rendered systemd unit contents and target filesystem paths."""

    mount_unit_name: str
    mount_unit_path: Path
    mount_unit_content: str
    override_path: Path | None
    override_content: str | None


def render_systemd_units(
    instance: InstanceConfig,
    *,
    config_path: Path,
    service_unit: str | None,
    unit_dir: Path = Path("/etc/systemd/system"),
    lockdown_bin: str | None = None,
) -> SystemdUnits:
    """Render mount ordering unit and optional DB drop-in override."""
    env = _jinja_env()
    resolved_bin = lockdown_bin or shutil.which("lockdown") or f"{sys.executable} -m lockdown"
    m_name = mount_unit_name(instance.name)
    m_path = unit_dir / m_name
    m_content = env.get_template("lockdown-mount.service.j2").render(
        instance_name=instance.name,
        service_unit=service_unit,
        lockdown_bin=resolved_bin,
        config_path=str(config_path.resolve()),
    )

    o_path = None
    o_content = None
    if service_unit:
        o_path = unit_dir / f"{service_unit}.service.d" / f"10-lockdown-{instance.name}.conf"
        o_content = env.get_template("db-override.conf.j2").render(
            service_unit=service_unit,
            mount_unit=m_name,
            mount_point=instance.volume.mount_point,
        )

    return SystemdUnits(
        mount_unit_name=m_name,
        mount_unit_path=m_path,
        mount_unit_content=m_content,
        override_path=o_path,
        override_content=o_content,
    )


def install_systemd_units(
    instance: InstanceConfig,
    *,
    config_path: Path,
    service_unit: str | None,
    runner: CommandRunner,
    unit_dir: Path = Path("/etc/systemd/system"),
    enable: bool = True,
    lockdown_bin: str | None = None,
) -> SystemdUnits:
    """Write systemd units atomically, reload daemon, and optionally enable mount unit."""
    units = render_systemd_units(
        instance,
        config_path=config_path,
        service_unit=service_unit,
        unit_dir=unit_dir,
        lockdown_bin=lockdown_bin,
    )
    if not runner.dry_run:
        units.mount_unit_path.parent.mkdir(parents=True, exist_ok=True)
        units.mount_unit_path.write_text(units.mount_unit_content, encoding="utf-8")
        if units.override_path and units.override_content:
            units.override_path.parent.mkdir(parents=True, exist_ok=True)
            units.override_path.write_text(units.override_content, encoding="utf-8")
    runner.run(["systemctl", "daemon-reload"])
    if enable:
        runner.run(["systemctl", "enable", units.mount_unit_name])
    return units


def remove_systemd_units(
    instance: InstanceConfig,
    *,
    service_unit: str | None,
    runner: CommandRunner,
    unit_dir: Path = Path("/etc/systemd/system"),
) -> None:
    """Disable and remove systemd units installed for instance."""
    m_name = mount_unit_name(instance.name)
    m_path = unit_dir / m_name
    o_path = (
        unit_dir / f"{service_unit}.service.d" / f"10-lockdown-{instance.name}.conf"
        if service_unit
        else None
    )
    runner.run(["systemctl", "disable", m_name], check=False)
    if not runner.dry_run:
        m_path.unlink(missing_ok=True)
        if o_path:
            o_path.unlink(missing_ok=True)
    runner.run(["systemctl", "daemon-reload"])
