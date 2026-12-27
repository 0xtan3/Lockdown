<div align="center">
<img src="logo.png" alt="Lockdown Logo">
</div>

# LOCKDOWN v2.0: LUKS2 Data-at-Rest Encryption & Database Infra Manager

[![License](https://img.shields.io/badge/license-MIT-blue.svg)](https://opensource.org/licenses/MIT)

Lockdown is a Python CLI tool that manages **LUKS2 data-at-rest encryption** and end-to-end Linux infrastructure setup for **PostgreSQL**, **MongoDB**, **MySQL/MariaDB**, **self-hosted Supabase**, and **generic stateful services** from a single Pydantic-validated `lockdown.yaml`.

> Upstream PostgreSQL does not ship built-in transparent data encryption (TDE), and MongoDB Community Edition does not include WiredTiger encryption at rest. Placing LUKS2 underneath each service's data directory gives uniform, battle-tested block encryption across all of them.

## What's New in v2.0 (Python Rewrite)

- **Clean Python 3.11+ package** (`click`, `rich`, `pydantic`, `PyYAML`, `cryptography`, `Jinja2`).
- **Safe execution**: All external commands run via `argv` lists with `shell=False`; passphrases flow strictly over `stdin` or short-lived `0600` temp files (never CLI arguments or logs).
- **Full LUKS2 lifecycle**: Loop-backed images (sparse/preallocated, online resize) and raw block devices, `losetup -f --show`, ordered teardown (`umount` → `luksClose` → `losetup -d`), `0600` header backups, and verified key rotation (`verify old` → `add new` → `verify new` → `remove old`).
- **Database engine adapters**:
  - `postgresql`: Cluster version detection, `conf.d/99-lockdown.conf`, `pg_isready`, `pg_dumpall`/`psql`.
  - `mongodb`: Safe YAML rewrite of `storage.dbPath` in `mongod.conf`, `mongosh` ping, `mongodump`/`mongorestore`.
  - `mysql`: `99-lockdown.cnf` `datadir` drop-in, `mysqladmin ping`, `mysqldump`/`mysql`.
  - `supabase`: Self-hosted Docker Compose Supabase — encrypts both `db/data` (PostgreSQL) and `storage/` (uploaded bucket objects) via a generated `docker-compose.override.yml`, bundles both into one `.ldbk` backup archive, and exports `db` + `storage` Compose services.
  - `generic`: Any service/directory (Redis, SQLite, uploads) with consistent stop/tar/start backups.
- **Rollback-safe migration**: Migrates existing DB data via `rsync -aHAX`, verifies file count and byte parity, retains `<orig>.lockdown-backup-<timestamp>` until health check passes, and rolls back automatically on failure.
- **Whole-infra provisioning**:
  - Generates `systemd` mount ordering units (`RequiresMountsFor=`, `Requires=`, `After=`) so databases cannot start onto an unmounted directory.
  - Generates hardened `docker-compose.yml` + `.env.example` wired to encrypted host volumes (`lockdown export-compose`).
- **Authenticated encrypted backups (`.ldbk`)**:
  - **Asymmetric encrypt-only (`LDBK2`)**: Encrypt backups with an **X.509 RSA public certificate** (`lockdown generate-cert` — free self-signed cert) using **RSA-OAEP-SHA256 + AES-256-GCM** so DB servers can never decrypt past backups.
  - **Passphrase (`LDBK1`)**: `scrypt` + **AES-256-GCM** with authenticated JSON manifest, SHA-256 verification, retention pruning, and optional SCP upload.
- **Pluggable KMS interface**: Ships with `prompt` (in-memory only) and `keyfile` (atomic `0600` permissions checked on every read), plus extension stubs for `vault`, `aws-kms`, `gcp-kms`, `azure-kv`, and `tpm2`.

## Installation

### System Prerequisites (Linux host)

- Python 3.11+
- `cryptsetup` (LUKS2), `util-linux` (`losetup`, `mount`), `e2fsprogs` (`mkfs.ext4`) or `xfsprogs` (`mkfs.xfs`), `rsync`
- Optional: `systemd`, `docker`, database client/server packages

### Install Lockdown

```bash
git clone https://github.com/0xtan3/Lockdown.git
cd Lockdown
python3 -m venv .venv
source .venv/bin/activate
pip install .
```

For development and tests:

```bash
pip install -e ".[dev]"
```

## Quickstart

1. **Check host prerequisites**:

   ```bash
   lockdown doctor
   ```

2. **Generate a configuration** (or copy [lockdown.yaml.example](lockdown.yaml.example)):

   ```bash
   lockdown init \
     --engine postgresql \
     --name pg-main \
     --mount /mnt/lockdown/pg-main \
     --size 20G \
     --kms keyfile
   ```

3. **Preview and run setup**:

   ```bash
   lockdown --dry-run setup
   sudo lockdown setup
   ```

4. **Day-2 operations**:

   ```bash
   sudo lockdown status
   # Optional (free): generate a self-signed backup cert on a trusted/offline machine
   lockdown generate-cert --cert ./backup-pub.pem --key ./backup-priv.pem
   # Copy ONLY backup-pub.pem to the DB server for encrypt-only backups:
   sudo lockdown backup --public-cert /etc/lockdown/certs/backup-pub.pem
   # Restore later using the off-host private key (or passphrase for LDBK1):
   sudo lockdown restore --file /var/backups/lockdown/pg-main/pg-main-20260101T000000Z.ldbk --private-key ./backup-priv.pem
   sudo lockdown rotate-key
   sudo lockdown resize --size 40G
   sudo lockdown header-backup
   sudo lockdown close --stop-service   # alias: lock
   sudo lockdown open --start-service   # alias: unlock
   ```

5. **Docker Compose export**:

   ```bash
   lockdown export-compose --output-dir ./deploy
   ```

## Security Model

- Plaintext keys are **never** written to `./data/initial_password` like v1.0.
- `kms.provider: prompt` keeps passphrases strictly in memory.
- `kms.provider: keyfile` creates files atomically with `0600` permissions and refuses to read group- or world-readable keyfiles.
- Encrypted backups (`LDBK1`) derive keys via `scrypt` (`n=2^15, r=8, p=1`) and protect both ciphertext and metadata manifest with **AES-256-GCM** AAD authentication.
- `setup` refuses to format block devices backing `/`, `/boot`, `/usr`, `/var`, `/etc`, or any currently mounted path.
- `lockdown.sh` and the original v1.0 Bash scripts remain preserved in git history on branch `Lockdown_v1.0`.

## Running Tests

```bash
python3 -m unittest discover -s tests -v
# or with pytest:
pytest
```

## License

MIT License — see [LICENSE](LICENSE).
