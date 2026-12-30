<div align="center">
<img src="https://raw.githubusercontent.com/0xtan3/Lockdown/main/assets/logo.png" alt="Lockdown" width="320">

**Data-at-rest encryption & database infra manager for PostgreSQL, MongoDB, MySQL/MariaDB, Supabase, Redis, and Qdrant.**

[![CI](https://github.com/0xtan3/Lockdown/actions/workflows/ci.yml/badge.svg)](https://github.com/0xtan3/Lockdown/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/lockdownctl)](https://pypi.org/project/lockdownctl/)
[![Release](https://img.shields.io/github/v/release/0xtan3/Lockdown?display_name=tag)](https://github.com/0xtan3/Lockdown/releases)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

</div>

---

Upstream **PostgreSQL** has no built-in transparent data encryption (TDE), and **MongoDB Community Edition** does not include WiredTiger encryption at rest. **Lockdown** puts battle-tested **LUKS2** block encryption underneath your database data directories—handling provisioning, safe migration, `systemd` boot ordering, Docker Compose exports, key rotation, and encrypt-only backups from a single `lockdown.yaml`.

<div align="center">
<img src="https://raw.githubusercontent.com/0xtan3/Lockdown/main/assets/demo.gif" alt="Lockdown CLI Demo" width="820">
</div>

## Why Lockdown?

| Capability | Manual `cryptsetup` scripts | Enterprise DB TDE | **Lockdown v2.0** |
| :--- | :---: | :---: | :---: |
| Works with Postgres, MongoDB Community, MySQL & Supabase | Manual per DB | License / Enterprise only | **Yes — one config** |
| Rollback-safe data migration (`rsync -aHAX` + parity check) | No | N/A | **Built-in** |
| Prevents DB starting onto unmounted directory (`systemd` drop-in) | Easy to forget | N/A | **Automatic** |
| Safe LUKS2 key rotation (`verify → add → verify → remove`) | Manual | Varies | **Built-in** |
| Encrypt-only asymmetric backups (`.ldbk` via X.509 RSA-4096) | No | Paid add-on | **Free & built-in** |
| Docker Compose export (`--volume-only` + hardened templates) | No | N/A | **Built-in** |
| `--dry-run`, secret redaction & `lockdown doctor` | No | N/A | **Built-in** |

## Architecture

```mermaid
flowchart LR
    Config["lockdown.yaml\n(Pydantic v2)"] --> CLI["lockdown CLI\n(Click + Rich)"]
    CLI --> Prov["Deployer\n(migrate + rollback)"]
    CLI --> Backup["Backups (.ldbk)\nLDBK1 / LDBK2"]
    CLI --> Compose["Docker Compose\nexport-compose"]

    Prov --> KMS["KeyProvider\nprompt | keyfile | KMS*"]
    Prov --> LUKS["LUKS2 Manager\nloop / raw block"]
    Prov --> Systemd["systemd\nRequiresMountsFor"]
    Prov --> Engines["DB Adapters\nPG | Mongo | MySQL | Supabase | Generic"]

    Backup --> Engines
    Backup --> Crypto["AES-256-GCM\nscrypt / RSA-OAEP"]
```

*\*Built-in KMS providers: `prompt`, `keyfile`, `vault` (HashiCorp Vault / OpenBao with KV v2, AppRole & mTLS), `aws-kms`, and `tpm2` (Clevis). `gcp-kms` and `azure-kv` remain plugin stubs.*

## Installation

### Host Prerequisites (Linux)

```bash
sudo apt update && sudo apt install -y cryptsetup util-linux e2fsprogs rsync python3-venv
```

*(Install `xfsprogs` if using `filesystem: xfs`.)*

### Install Lockdown

```bash
# Recommended (installs both `lockdown` and `lockdownctl` commands)
pipx install lockdownctl

# Or install from source
git clone https://github.com/0xtan3/Lockdown.git
cd Lockdown
python3 -m venv .venv
source .venv/bin/activate
pip install .
```

Check your host immediately:

```bash
sudo .venv/bin/lockdown doctor
```

## Quickstart

### 1. Native Linux Database (PostgreSQL / MongoDB / MySQL)

```bash
# Generate validated config (or copy lockdown.yaml.example)
sudo .venv/bin/lockdown init \
  --engine postgresql \
  --name pg-main \
  --mount /mnt/lockdown/pg-main \
  --size 20G \
  --kms keyfile \
  --install-packages

# Preview every command safely, then apply
sudo .venv/bin/lockdown --dry-run setup
sudo .venv/bin/lockdown setup
sudo .venv/bin/lockdown status
```

Use `--mode block --device /dev/nvme1n1` for a dedicated disk/EBS volume instead of a loop image.

### 2. Docker Compose (PostgreSQL / MongoDB / MySQL / Supabase)

```bash
# Initialize without host package installs
sudo .venv/bin/lockdown init \
  --engine supabase \
  --name supa-main \
  --mount /mnt/lockdown/supa-main \
  --size 50G \
  --sparse \
  --kms keyfile \
  --no-systemd

# Provision ONLY the LUKS2 volume + subdirectories (skips host DB service checks)
sudo .venv/bin/lockdown setup --volume-only

# Export hardened docker-compose.yml + .env.example wired to the encrypted mount
.venv/bin/lockdown export-compose --output-dir ./deploy
```

> Always run `sudo lockdown open` **before** `docker compose up -d`, and `docker compose down` **before** `sudo lockdown close`.

### 3. Encrypt-Only Backups (`LDBK2` — free self-signed cert)

Generate a keypair on a **trusted/offline machine** (no paid CA needed):

```bash
lockdown generate-cert --cert ./backup-pub.pem --key ./backup-priv.pem
```

Copy **only** `backup-pub.pem` to the DB server. Even if the DB host is compromised, past backups stay unreadable without `backup-priv.pem`:

```bash
sudo .venv/bin/lockdown backup --public-cert /etc/lockdown/certs/backup-pub.pem
sudo .venv/bin/lockdown restore --file <archive.ldbk> --private-key ./backup-priv.pem
```

## Day-2 Commands

```bash
sudo .venv/bin/lockdown status
sudo .venv/bin/lockdown rotate-key           # verify old -> add new -> verify new -> remove old
sudo .venv/bin/lockdown resize --size 40G    # grow loop image + LUKS2 + ext4/xfs online
sudo .venv/bin/lockdown header-backup        # 0600 LUKS2 header backup
sudo .venv/bin/lockdown close --stop-service # umount -> luksClose -> losetup -d (alias: lock)
sudo .venv/bin/lockdown open --start-service # alias: unlock
sudo .venv/bin/lockdown destroy --confirm    # confirmation-gated teardown
```

## Supported Engines

| Engine | What Lockdown Manages |
| :--- | :--- |
| `postgresql` | Cluster detection, `conf.d/99-lockdown.conf`, `pg_isready`, `pg_dumpall`/`psql` |
| `mongodb` | Safe YAML rewrite of `storage.dbPath` in `mongod.conf`, `mongosh` ping, `mongodump`/`mongorestore` |
| `mysql` | `99-lockdown.cnf` `datadir` drop-in, `mysqladmin ping`, `mysqldump`/`mysql` |
| `supabase` | Self-hosted `db/data` + `storage/` via `docker-compose.override.yml`, combined `db.sql` + `storage/` `.ldbk` backups |
| `redis` | `redis.conf` `dir` rewrite, `redis-cli ping`, `SAVE` + tar snapshots with traversal guard |
| `qdrant` | Vector DB storage under LUKS2, `/healthz` checks, Compose export (`qdrant/qdrant`), tar snapshots with traversal guard |
| `generic` | Any stateful directory/service with stop/`tar`/start consistency |

## HA, Replication & Boot Unlock

- **Remote KMS boot ordering & retries (`v2.1.1+`)**: For `vault` and `aws-kms`, generated `systemd` units wait for `network-online.target` and run `lockdown open --retries 5 --retry-delay 5` with exponential backoff (configurable via `kms.options.open_retries` and `kms.options.open_retry_delay`).
- **Fail-closed behavior**: If the key service stays unreachable after all retries, the volume remains locked, the database refuses to start onto an unmounted folder, and the rest of the OS boots normally. Keep an offline recovery passphrase in a second LUKS2 key slot (`cryptsetup luksAddKey`) for break-glass access.
- **Replicas, WAL & in-transit TLS**: Run Lockdown on each replica's own volume, encrypt backups as streaming `LDBK3` archives (use `LDBK3-cert` so DB hosts can only encrypt, not decrypt old backups), place any local WAL archive directory on an encrypted mount (or encrypt shipped WAL segments), and enable TLS on the database replication stream itself (`ssl=on` / `hostssl` in PostgreSQL, `net.tls` in MongoDB, `require_secure_transport` in MySQL).

## Security Model

- All external commands execute with `shell=False`; passphrases travel strictly over `stdin` or zero-wiped `0600` temporary files.
- `kms.provider: prompt` keeps passphrases in memory only; `keyfile` enforces atomic `0600` creation and refuses group/world-readable files.
- Refuses to format block devices backing `/`, `/boot`, `/usr`, `/var`, `/etc`, or currently mounted paths.
- Back up your **keyfile / private backup key** and **LUKS2 header backup** off-host. See [SECURITY.md](SECURITY.md) for the full threat model and vulnerability reporting process.

## Roadmap

- [x] Python v2.0 rewrite with Pydantic v2, `dry-run`, rollback-safe migration & `systemd` drop-ins
- [x] PostgreSQL, MongoDB, MySQL/MariaDB, self-hosted Supabase, Redis, Qdrant & generic adapters
- [x] Asymmetric encrypt-only `LDBK2` / streaming chunked `LDBK3` backups & `lockdown generate-cert`
- [x] `setup --volume-only` for Docker Compose workflows & real LUKS2 CI integration tests
- [x] HashiCorp Vault / OpenBao (`vault`, mTLS + AppRole), AWS KMS (`aws-kms`) & TPM2 (`tpm2`) providers
- [x] Remote KMS `network-online.target` ordering & exponential backoff unlock retries (`v2.1.1`)
- [x] Automated tag-based GitHub Release & PyPI Trusted Publishing workflow (`release.yml`)
- [x] Terminal demo GIF & security hardening (`bandit` + `ruff` S + symlink/config guards)
- [ ] GCP KMS (`gcp-kms`) & Azure Key Vault (`azure-kv`) providers

## Contributing & License

Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md).
Licensed under the **MIT License** — see [LICENSE](LICENSE).
Legacy v1.0 Bash scripts remain preserved in git history on branch `Lockdown_v1.0`.
