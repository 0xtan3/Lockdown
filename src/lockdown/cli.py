"""Rich + Click command-line interface for Lockdown v2.0."""

from __future__ import annotations

import getpass
import sys
from dataclasses import dataclass
from pathlib import Path

import click
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from lockdown import __version__
from lockdown.config import (
    BackupConfig,
    InstanceConfig,
    KmsConfig,
    LockdownConfig,
    ServiceConfig,
    VolumeConfig,
    dump_config,
    load_config,
)
from lockdown.crypto.archive import (
    LDBK2_MAGIC,
    LDBK3_MAGIC,
    LDBK3_MODE_CERT,
    generate_backup_certificate,
    is_private_key_encrypted,
)
from lockdown.crypto.keyfile import generate_passphrase, read_keyfile_checked
from lockdown.crypto.luks import LuksManager
from lockdown.engines.registry import get_engine, list_engines
from lockdown.errors import ConfigError, LockdownError
from lockdown.infra.backup import create_backup, restore_backup
from lockdown.infra.compose import export_compose
from lockdown.infra.deploy import Deployer
from lockdown.infra.doctor import run_doctor
from lockdown.infra.systemd import (
    DEFAULT_REMOTE_OPEN_RETRIES,
    DEFAULT_REMOTE_RETRY_DELAY,
    remove_systemd_units,
)
from lockdown.kms.registry import build_key_provider, fetch_key_with_retry, list_providers
from lockdown.system import SubprocessRunner, format_bytes, require_root


@dataclass
class AppContext:
    """Shared CLI options injected into Click subcommands."""

    config_path: Path
    instance_name: str | None
    dry_run: bool
    verbose: bool
    allow_insecure_config: bool
    console: Console
    err_console: Console

    def make_runner(self) -> SubprocessRunner:
        def _log(msg: str) -> None:
            if self.verbose or self.dry_run:
                self.console.print(f"[dim]$ {msg}[/dim]")

        return SubprocessRunner(dry_run=self.dry_run, on_command=_log)

    def load_cfg(self) -> LockdownConfig:
        return load_config(self.config_path, allow_insecure_config=self.allow_insecure_config)


def _prompt_backup_passphrase(
    passphrase_file: Path | None,
    *,
    confirm: bool = False,
) -> bytes:
    if passphrase_file is not None:
        return read_keyfile_checked(passphrase_file)
    first = getpass.getpass("Enter backup encryption passphrase: ")
    if not first:
        raise LockdownError("Backup passphrase cannot be empty.")
    if confirm:
        second = getpass.getpass("Confirm backup encryption passphrase: ")
        if first != second:
            raise LockdownError("Backup passphrases do not match.")
    return first.encode("utf-8")


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(__version__, prog_name="lockdown")
@click.option(
    "-c",
    "--config",
    "config_path",
    type=click.Path(dir_okay=False, path_type=Path),
    default=Path("lockdown.yaml"),
    show_default=True,
    help="Path to Lockdown YAML configuration file.",
)
@click.option(
    "-i",
    "--instance",
    "instance_name",
    type=str,
    default=None,
    help="Target a specific instance name when multiple are defined.",
)
@click.option(
    "--dry-run",
    is_flag=True,
    help="Print planned system commands without modifying the host.",
)
@click.option(
    "-v",
    "--verbose",
    is_flag=True,
    help="Echo executed commands (secrets are always redacted).",
)
@click.option(
    "--allow-insecure-config",
    is_flag=True,
    help="Allow loading symlinked or group/world-writable config files as root (unsafe).",
)
@click.pass_context
def cli(
    ctx: click.Context,
    config_path: Path,
    instance_name: str | None,
    dry_run: bool,
    verbose: bool,
    allow_insecure_config: bool,
) -> None:
    """Lockdown v2.0 — LUKS2 data-at-rest encryption for databases & services."""
    ctx.obj = AppContext(
        config_path=config_path,
        instance_name=instance_name,
        dry_run=dry_run,
        verbose=verbose,
        allow_insecure_config=allow_insecure_config,
        console=Console(),
        err_console=Console(stderr=True),
    )


@cli.command("init")
@click.option("--engine", type=click.Choice(list_engines()), required=True, help="Database/service engine.")
@click.option("--name", type=str, required=True, help="Instance slug (e.g. pg-main, mongo-prod).")
@click.option("--mount", "mount_point", type=str, required=True, help="Absolute mount point path.")
@click.option("--mode", type=click.Choice(["loop", "block"]), default="loop", show_default=True)
@click.option("--image-path", type=str, default=None, help="Loop image file path (for mode=loop).")
@click.option("--size", type=str, default="10G", show_default=True, help="Loop image size (for mode=loop).")
@click.option("--device", type=str, default=None, help="Raw block device path under /dev/ (for mode=block).")
@click.option("--sparse", is_flag=True, help="Allocate loop image sparsely with truncate.")
@click.option("--filesystem", type=click.Choice(["ext4", "xfs"]), default="ext4", show_default=True)
@click.option("--kms", "kms_provider", type=click.Choice(list_providers()), default="prompt", show_default=True)
@click.option("--keyfile-path", type=str, default=None, help="Path for 0600 keyfile (when kms=keyfile).")
@click.option("--install-packages", is_flag=True, help="Install DB packages automatically during setup.")
@click.option("--source-data-dir", type=str, default=None, help="Existing data directory to migrate.")
@click.option("--no-systemd", is_flag=True, help="Do not generate systemd mount ordering units.")
@click.option("--output", type=click.Path(dir_okay=False, path_type=Path), default=None, help="Output YAML path.")
@click.option("--force", is_flag=True, help="Overwrite existing config file.")
@click.pass_obj
def cmd_init(
    app: AppContext,
    engine: str,
    name: str,
    mount_point: str,
    mode: str,
    image_path: str | None,
    size: str,
    device: str | None,
    sparse: bool,
    filesystem: str,
    kms_provider: str,
    keyfile_path: str | None,
    install_packages: bool,
    source_data_dir: str | None,
    no_systemd: bool,
    output: Path | None,
    force: bool,
) -> None:
    """Generate a validated lockdown.yaml configuration file."""
    target = output or app.config_path
    if target.exists() and not force:
        raise ConfigError(f"{target} already exists. Pass --force to overwrite.")

    if mode == "loop":
        resolved_img = image_path or f"/var/lib/lockdown/images/{name}.img"
        vol = VolumeConfig(
            mode="loop",
            image_path=resolved_img,
            size=size,
            sparse=sparse,
            mount_point=mount_point,
            filesystem=filesystem,  # type: ignore[arg-type]
        )
    else:
        vol = VolumeConfig(
            mode="block",
            device=device,
            size=None,
            mount_point=mount_point,
            filesystem=filesystem,  # type: ignore[arg-type]
        )

    resolved_keyfile = keyfile_path
    if kms_provider == "keyfile" and not resolved_keyfile:
        resolved_keyfile = f"/etc/lockdown/keys/{name}.key"

    inst = InstanceConfig(
        name=name,
        volume=vol,
        kms=KmsConfig(provider=kms_provider, keyfile_path=resolved_keyfile),  # type: ignore[arg-type]
        service=ServiceConfig(
            engine=engine,  # type: ignore[arg-type]
            install_packages=install_packages,
            source_data_dir=source_data_dir,
        ),
        backup=BackupConfig(directory=f"/var/backups/lockdown/{name}"),
        enable_systemd=not no_systemd,
    )
    cfg = LockdownConfig(instances=[inst])
    dump_config(cfg, target)
    app.console.print(
        Panel.fit(
            f"Wrote validated config to [bold]{target}[/bold]\n"
            f"Instance: [cyan]{name}[/cyan] ({engine}) -> [green]{mount_point}[/green]",
            title="Lockdown init",
        )
    )


@cli.command("doctor")
@click.pass_obj
def cmd_doctor(app: AppContext) -> None:
    """Check host prerequisites, kernel support, and keyfile permissions."""
    cfg = app.load_cfg() if app.config_path.is_file() else None
    results = run_doctor(cfg, config_path=app.config_path)

    table = Table(title="Lockdown Host Diagnostics")
    table.add_column("Check", style="bold")
    table.add_column("Status")
    table.add_column("Detail")
    table.add_column("Remediation", style="dim")

    has_fail = False
    for r in results:
        if r.status == "ok":
            badge = "[green]OK[/green]"
        elif r.status == "warn":
            badge = "[yellow]WARN[/yellow]"
        else:
            badge = "[red]FAIL[/red]"
            has_fail = True
        table.add_row(r.name, badge, r.detail, r.remediation)

    app.console.print(table)
    if has_fail:
        raise click.exceptions.Exit(1)


@cli.command("setup")
@click.option(
    "--volume-only",
    is_flag=True,
    help="Create/mount only the LUKS2 volume and data subdirs (ideal for Docker Compose hosts).",
)
@click.pass_obj
def cmd_setup(app: AppContext, volume_only: bool) -> None:
    """Provision LUKS2 volumes, migrate DB data safely, configure services, and install systemd units."""
    cfg = app.load_cfg()
    selected = cfg.select_instances(app.instance_name)
    runner = app.make_runner()
    deployer = Deployer(runner)

    for inst in selected:
        provider = build_key_provider(inst.kms, runner=runner)
        report = deployer.setup(
            inst,
            provider,
            config_path=app.config_path,
            volume_only=volume_only,
        )
        lines = [
            f"Engine: [cyan]{report.engine}[/cyan]",
            f"Mapper: [bold]/dev/mapper/{report.mapper_name}[/bold]",
            f"Mount: [green]{report.mount_point}[/green] (data: {report.data_dir})",
        ]
        if report.header_backup_path:
            lines.append(f"Header backup: {report.header_backup_path}")
        if report.migrated_from:
            lines.append(f"Migrated from: {report.migrated_from}")
        if report.original_backup_path:
            lines.append(
                f"Rollback copy kept at: [yellow]{report.original_backup_path}[/yellow] "
                "(remove once verified)"
            )
        if report.systemd_unit:
            lines.append(f"Systemd unit: {report.systemd_unit}")
        lines.append(f"Health: {'[green]OK[/green]' if report.healthy else '[red]FAIL[/red]'} ({report.health_detail})")
        app.console.print(Panel("\n".join(lines), title=f"Setup complete: {report.instance_name}"))


@cli.command("open")
@click.option("--start-service", is_flag=True, help="Start the attached DB/systemd service after mount.")
@click.option(
    "--retries",
    type=click.IntRange(min=1),
    default=None,
    help=f"Unlock attempts for remote KMS backends (default: {DEFAULT_REMOTE_OPEN_RETRIES} remote, 1 local).",
)
@click.option(
    "--retry-delay",
    type=click.FloatRange(min=0.0),
    default=None,
    help=f"Initial exponential backoff delay in seconds (default: {DEFAULT_REMOTE_RETRY_DELAY}).",
)
@click.pass_obj
def cmd_open(
    app: AppContext,
    start_service: bool,
    retries: int | None,
    retry_delay: float | None,
) -> None:
    """Unlock and mount LUKS2 volume(s)."""
    require_root(dry_run=app.dry_run, action="Opening LUKS2 volumes")
    cfg = app.load_cfg()
    selected = cfg.select_instances(app.instance_name)
    runner = app.make_runner()
    luks = LuksManager(runner)

    for inst in selected:
        provider = build_key_provider(inst.kms, runner=runner)
        resolved_retries = (
            retries
            if retries is not None
            else int(
                inst.kms.options.get(
                    "open_retries",
                    DEFAULT_REMOTE_OPEN_RETRIES if provider.is_remote else 1,
                )
            )
        )
        resolved_delay = (
            retry_delay
            if retry_delay is not None
            else float(inst.kms.options.get("open_retry_delay", DEFAULT_REMOTE_RETRY_DELAY))
        )
        key_bytes = fetch_key_with_retry(
            provider,
            inst.name,
            create=False,
            retries=resolved_retries,
            retry_delay=resolved_delay,
            on_retry=lambda attempt, total, delay, exc, name=inst.name: app.err_console.print(
                f"[yellow]Retry {attempt}/{total}[/yellow] unlocking [bold]{name}[/bold] "
                f"in {delay:.1f}s ({exc})"
            ),
        )
        mount_path = luks.unlock_and_mount(inst.volume, inst.mapper_name, key_bytes)
        if start_service:
            get_engine(inst.service).start(runner)
        app.console.print(
            f"[green]Opened[/green] [bold]{inst.name}[/bold] -> {mount_path} "
            f"(/dev/mapper/{inst.mapper_name})"
        )


@cli.command("close")
@click.option("--stop-service", is_flag=True, help="Stop the attached DB/systemd service before unmount.")
@click.pass_obj
def cmd_close(app: AppContext, stop_service: bool) -> None:
    """Unmount, close LUKS2 mapper, and detach loop device in safe order."""
    require_root(dry_run=app.dry_run, action="Closing LUKS2 volumes")
    cfg = app.load_cfg()
    selected = cfg.select_instances(app.instance_name)
    runner = app.make_runner()
    luks = LuksManager(runner)

    for inst in selected:
        if stop_service:
            get_engine(inst.service).stop(runner)
        luks.lock(inst.volume, inst.mapper_name)
        app.console.print(f"[green]Closed[/green] [bold]{inst.name}[/bold] ({inst.mapper_name})")


cli.add_command(cmd_open, name="unlock")
cli.add_command(cmd_close, name="lock")


@cli.command("status")
@click.pass_obj
def cmd_status(app: AppContext) -> None:
    """Show LUKS2 lock/mount status, space usage, and DB health."""
    cfg = app.load_cfg()
    selected = cfg.select_instances(app.instance_name)
    runner = app.make_runner()
    luks = LuksManager(runner)

    table = Table(title="Lockdown Instance Status")
    table.add_column("Instance", style="bold")
    table.add_column("Engine")
    table.add_column("LUKS")
    table.add_column("Mount")
    table.add_column("Cipher")
    table.add_column("Usage")
    table.add_column("Service")

    for inst in selected:
        st = luks.status(inst.volume, inst.mapper_name)
        engine = get_engine(inst.service)
        healthy, detail = engine.health_check(runner)
        luks_badge = "[green]OPEN[/green]" if st.is_open else "[yellow]LOCKED[/yellow]"
        mount_badge = f"[green]{st.mount_point}[/green]" if st.is_mounted else "[dim]unmounted[/dim]"
        usage_str = (
            f"{format_bytes(st.used_bytes)} / {format_bytes(st.size_bytes)}"
            if st.used_bytes is not None
            else format_bytes(st.size_bytes)
        )
        svc_badge = f"[green]OK[/green] ({detail})" if healthy else f"[yellow]DOWN[/yellow] ({detail})"
        table.add_row(
            inst.name,
            inst.service.engine,
            luks_badge,
            mount_badge,
            st.cipher or inst.volume.cipher,
            usage_str,
            svc_badge,
        )

    app.console.print(table)


@cli.command("rotate-key")
@click.pass_obj
def cmd_rotate_key(app: AppContext) -> None:
    """Safely rotate a LUKS2 key (verify old -> add new -> verify new -> remove old)."""
    require_root(dry_run=app.dry_run, action="Rotating LUKS2 keys")
    cfg = app.load_cfg()
    inst = cfg.get_instance(app.instance_name)
    runner = app.make_runner()
    luks = LuksManager(runner)
    provider = build_key_provider(inst.kms, runner=runner)

    old_key = provider.get_key(inst.name, create=False)
    if provider.interactive:
        first = getpass.getpass(f"Enter NEW passphrase for '{inst.name}': ")
        second = getpass.getpass(f"Confirm NEW passphrase for '{inst.name}': ")
        if not first or first != second:
            raise LockdownError("New passphrases were empty or did not match.")
        new_key = first.encode("utf-8")
    else:
        new_key = generate_passphrase(48).encode("utf-8")

    luks.rotate_key(inst.volume, inst.mapper_name, old_key, new_key)
    provider.store_key(inst.name, new_key)
    app.console.print(
        f"[green]Key rotated[/green] for [bold]{inst.name}[/bold] ({provider.describe()})."
    )


@cli.command("resize")
@click.option("--size", "new_size", required=True, help="New target size (must exceed current size, e.g. 20G).")
@click.pass_obj
def cmd_resize(app: AppContext, new_size: str) -> None:
    """Grow a LUKS2 volume and its ext4/xfs filesystem online."""
    require_root(dry_run=app.dry_run, action="Resizing LUKS2 volume")
    cfg = app.load_cfg()
    inst = cfg.get_instance(app.instance_name)
    runner = app.make_runner()
    luks = LuksManager(runner)
    key_bytes = build_key_provider(inst.kms, runner=runner).get_key(inst.name, create=False)
    luks.resize(inst.volume, inst.mapper_name, new_size, key_bytes=key_bytes)
    app.console.print(f"[green]Resized[/green] [bold]{inst.name}[/bold] to {new_size}.")


@cli.command("header-backup")
@click.option("--output", type=click.Path(dir_okay=False, path_type=Path), default=None)
@click.pass_obj
def cmd_header_backup(app: AppContext, output: Path | None) -> None:
    """Save a 0600 backup of the LUKS2 header."""
    require_root(dry_run=app.dry_run, action="Backing up LUKS2 header")
    cfg = app.load_cfg()
    inst = cfg.get_instance(app.instance_name)
    out = LuksManager(app.make_runner()).backup_header(inst.volume, inst.mapper_name, output)
    app.console.print(f"[green]Header backup saved[/green] to [bold]{out}[/bold] (mode 0600).")


@cli.command("header-restore")
@click.option("--file", "backup_file", type=click.Path(dir_okay=False, path_type=Path), required=True)
@click.option("--confirm", is_flag=True, help="Confirm destructive header overwrite.")
@click.pass_obj
def cmd_header_restore(app: AppContext, backup_file: Path, confirm: bool) -> None:
    """Restore a LUKS2 header from a backup file."""
    require_root(dry_run=app.dry_run, action="Restoring LUKS2 header")
    cfg = app.load_cfg()
    inst = cfg.get_instance(app.instance_name)
    if not confirm and not click.confirm(
        f"Restore LUKS2 header from {backup_file} onto '{inst.name}'? This overwrites the current header."
    ):
        raise click.Abort()
    LuksManager(app.make_runner()).restore_header(inst.volume, backup_file)
    app.console.print(f"[green]Header restored[/green] for [bold]{inst.name}[/bold].")


@cli.command("generate-cert")
@click.option(
    "--cert",
    "cert_path",
    type=click.Path(dir_okay=False, path_type=Path),
    required=True,
    help="Output path for the public X.509 certificate (copy this to DB servers).",
)
@click.option(
    "--key",
    "key_path",
    type=click.Path(dir_okay=False, path_type=Path),
    required=True,
    help="Output path for the RSA private key (store this OFF-HOST securely!).",
)
@click.option("--common-name", default="lockdown-backup", show_default=True)
@click.option("--days", type=int, default=3650, show_default=True, help="Validity period in days.")
@click.option("--key-size", type=click.Choice(["2048", "4096"]), default="4096", show_default=True)
@click.option(
    "--no-passphrase",
    is_flag=True,
    help="Do not encrypt the private key PEM with a passphrase (not recommended).",
)
@click.option("--force", is_flag=True, help="Overwrite existing certificate/key files.")
@click.pass_obj
def cmd_generate_cert(
    app: AppContext,
    cert_path: Path,
    key_path: Path,
    common_name: str,
    days: int,
    key_size: str,
    no_passphrase: bool,
    force: bool,
) -> None:
    """Generate a free self-signed RSA X.509 keypair for encrypt-only .ldbk backups."""
    key_pw: bytes | None = None
    if not no_passphrase:
        first = getpass.getpass("Passphrase to protect private key (leave blank for none): ")
        if first:
            second = getpass.getpass("Confirm private key passphrase: ")
            if first != second:
                raise LockdownError("Private key passphrases do not match.")
            key_pw = first.encode("utf-8")

    fingerprint = generate_backup_certificate(
        cert_path,
        key_path,
        common_name=common_name,
        days=days,
        key_size=int(key_size),
        key_passphrase=key_pw,
        overwrite=force,
    )
    app.console.print(
        Panel(
            f"Public cert (copy to DB server): [green]{cert_path}[/green] (mode 0644)\n"
            f"Private key (keep OFF-HOST!): [yellow]{key_path}[/yellow] (mode 0600)\n"
            f"RSA size: {key_size} bits | Validity: {days} days\n"
            f"SHA-256 fingerprint: [dim]{fingerprint}[/dim]\n\n"
            "Set `backup.public_cert_path` in lockdown.yaml for unattended encrypt-only backups.",
            title="Backup certificate generated",
        )
    )


@cli.command("backup")
@click.option("--output-dir", type=click.Path(file_okay=False, path_type=Path), default=None)
@click.option(
    "--public-cert",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
    help="Public X.509 PEM certificate for encrypt-only LDBK2 backups.",
)
@click.option(
    "--passphrase-file",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
    help="0600 file containing backup encryption passphrase (used for LDBK1 when no cert is set).",
)
@click.option("--upload", is_flag=True, help="Upload encrypted .ldbk archive via configured SCP target.")
@click.pass_obj
def cmd_backup(
    app: AppContext,
    output_dir: Path | None,
    public_cert: Path | None,
    passphrase_file: Path | None,
    upload: bool,
) -> None:
    """Create a consistent AES-256-GCM encrypted backup archive (.ldbk)."""
    cfg = app.load_cfg()
    inst = cfg.get_instance(app.instance_name)
    configured_cert = (
        Path(inst.backup.public_cert_path)
        if inst.backup and inst.backup.public_cert_path
        else None
    )
    resolved_cert = public_cert or configured_cert
    passphrase = (
        None
        if resolved_cert is not None
        else _prompt_backup_passphrase(passphrase_file, confirm=(passphrase_file is None))
    )
    result = create_backup(
        inst,
        passphrase,
        app.make_runner(),
        output_dir=output_dir,
        public_cert_path=resolved_cert,
        upload=upload,
    )
    msg = (
        f"Archive: [bold]{result.archive_path}[/bold]\n"
        f"Encryption: {result.encryption_mode}\n"
        f"Format: {result.format_name} ({format_bytes(result.size_bytes)})\n"
        f"SHA-256: [dim]{result.sha256}[/dim]"
    )
    if result.uploaded_to:
        msg += f"\nUploaded to: [cyan]{result.uploaded_to}[/cyan]"
    if result.pruned_files:
        msg += f"\nPruned old backups: {len(result.pruned_files)}"
    app.console.print(Panel(msg, title=f"Backup complete: {inst.name}"))


@cli.command("restore")
@click.option("--file", "archive_path", type=click.Path(dir_okay=False, path_type=Path), required=True)
@click.option(
    "--private-key",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
    help="RSA private key PEM for decrypting LDBK2 cert-encrypted backups.",
)
@click.option(
    "--passphrase-file",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
)
@click.option("--force", is_flag=True, help="Allow restoring even if archive engine differs.")
@click.pass_obj
def cmd_restore(
    app: AppContext,
    archive_path: Path,
    private_key: Path | None,
    passphrase_file: Path | None,
    force: bool,
) -> None:
    """Authenticate, verify SHA-256, decrypt, and restore an .ldbk backup archive."""
    cfg = app.load_cfg()
    inst = cfg.get_instance(app.instance_name)
    if not archive_path.is_file():
        raise LockdownError(f"Backup archive not found: {archive_path}")

    with open(archive_path, "rb") as fh:
        magic = fh.read(5)
        mode_byte = fh.read(1) if magic == LDBK3_MAGIC else b""

    uses_cert = magic == LDBK2_MAGIC or (
        magic == LDBK3_MAGIC and mode_byte == bytes([LDBK3_MODE_CERT])
    )
    passphrase: bytes | None = None
    priv_pw: bytes | None = None
    if uses_cert:
        resolved_priv = private_key or (
            Path(inst.backup.private_key_path)
            if inst.backup and inst.backup.private_key_path
            else None
        )
        if resolved_priv is not None and resolved_priv.is_file():
            if is_private_key_encrypted(resolved_priv.read_bytes()):
                if passphrase_file is not None:
                    priv_pw = read_keyfile_checked(passphrase_file)
                else:
                    entered = getpass.getpass("Enter private key passphrase: ")
                    priv_pw = entered.encode("utf-8") if entered else None
    else:
        passphrase = _prompt_backup_passphrase(passphrase_file, confirm=False)

    res = restore_backup(
        inst,
        archive_path,
        passphrase,
        app.make_runner(),
        private_key_path=private_key,
        private_key_password=priv_pw,
        force=force,
    )
    app.console.print(
        Panel(
            f"Restored: [bold]{res.archive_path}[/bold]\n"
            f"Encryption: {res.encryption_mode}\n"
            f"Engine: {res.engine} ({res.format_name})\n"
            f"Verified SHA-256: [dim]{res.sha256}[/dim]",
            title=f"Restore complete: {inst.name}",
        )
    )


@cli.command("export-compose")
@click.option(
    "--output-dir",
    type=click.Path(file_okay=False, path_type=Path),
    default=Path("."),
    show_default=True,
    help="Directory where docker-compose.yml and .env.example are written.",
)
@click.pass_obj
def cmd_export_compose(app: AppContext, output_dir: Path) -> None:
    """Generate a hardened docker-compose.yml wired to Lockdown-encrypted host volumes."""
    cfg = app.load_cfg()
    exported = export_compose(cfg, output_dir, instance_name=app.instance_name)
    app.console.print(
        Panel(
            f"Compose file: [bold]{exported.compose_path}[/bold]\n"
            f"Env template: [bold]{exported.env_example_path}[/bold]\n"
            "Unlock volumes first with `sudo lockdown open`, copy `.env.example` to `.env`, "
            "then run `docker compose up -d`.",
            title="Docker Compose exported",
        )
    )


@cli.command("destroy")
@click.option("--confirm", is_flag=True, help="Skip interactive confirmation prompt.")
@click.option("--remove-systemd", is_flag=True, help="Disable and remove generated systemd units.")
@click.option("--purge-data", is_flag=True, help="Delete loop image file (DESTRUCTIVE).")
@click.pass_obj
def cmd_destroy(
    app: AppContext,
    confirm: bool,
    remove_systemd: bool,
    purge_data: bool,
) -> None:
    """Safely unmount and lock an instance (optionally removing systemd units or loop image)."""
    require_root(dry_run=app.dry_run, action="Destroying instance")
    cfg = app.load_cfg()
    inst = cfg.get_instance(app.instance_name)
    if not confirm:
        typed = click.prompt(
            f"Type instance name '{inst.name}' to confirm teardown"
            + (" (INCLUDING deleting loop image)" if purge_data else ""),
            default="",
            show_default=False,
        )
        if typed != inst.name:
            raise LockdownError("Confirmation mismatch; aborting teardown.")

    runner = app.make_runner()
    engine = get_engine(inst.service)
    if engine.has_managed_service():
        try:
            engine.stop(runner)
        except LockdownError:
            pass
    luks = LuksManager(runner)
    luks.lock(inst.volume, inst.mapper_name)
    if remove_systemd:
        remove_systemd_units(inst, service_unit=engine.service_name(), runner=runner)
    if purge_data:
        luks.remove_loop_image(inst.volume)
    app.console.print(f"[green]Teardown complete[/green] for [bold]{inst.name}[/bold].")


def main() -> None:
    """Console entrypoint catching LockdownError cleanly."""
    try:
        cli(standalone_mode=True)
    except LockdownError as exc:
        Console(stderr=True).print(f"[bold red]Error:[/bold red] {exc}")
        sys.exit(exc.exit_code)


if __name__ == "__main__":
    main()
