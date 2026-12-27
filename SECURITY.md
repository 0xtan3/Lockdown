# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `2.x` (`main`) | Yes |
| `1.x` (`Lockdown_v1.0` branch) | No (legacy Bash — upgrade to v2.0) |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately via GitHub Security Advisories:
1. Go to the **Security** tab of `0xtan3/Lockdown`.
2. Click **Report a vulnerability**.
3. Include affected command/module, reproduction steps, environment details (OS, kernel, `cryptsetup` version, Python version), and potential impact.

We aim to acknowledge reports within 72 hours and coordinate a fix before public disclosure.

## Threat Model & Honest Scope

### What Lockdown protects against
- **Stolen disks, retired hardware, or raw volume snapshots** — underlying data directories are encrypted at rest with **LUKS2** (`aes-xts-plain64`, 512-bit key, `argon2id`).
- **Unmounted database startups** — generated `systemd` drop-ins (`RequiresMountsFor=`) prevent PostgreSQL, MongoDB, and MySQL from starting against an empty unencrypted mount directory.
- **Compromised DB server reading historical backups** — using `LDBK2` public-certificate backups (`lockdown generate-cert`), the DB server only holds the public certificate and cannot decrypt past `.ldbk` archives.
- **Secret leakage in process lists / shell injection** — commands execute with `shell=False`; passphrases travel strictly over `stdin` or zero-wiped `0600` temporary files.
- **Accidental destructive operations** — formatting mounted/OS-root devices is blocked, migrations retain rollback copies, and `destroy` requires explicit confirmation.

### What Lockdown does *not* protect against
- **A compromised `root` session while a volume is unlocked and mounted** (data is transparently decrypted by the kernel for the live database).
- **Physical memory / cold-boot attacks** against a running host.
- **Unencrypted rollback copies** left behind after migration until you verify and securely delete `<data_dir>.lockdown-backup-<timestamp>`.
- **Local `keyfile` theft** if you choose `kms.provider: keyfile` instead of `prompt` (or an external KMS once configured).
- **Lost keys or damaged LUKS headers** — losing both your key/private cert and LUKS header backup makes data permanently unrecoverable.
