# Contributing to Lockdown

Thanks for helping make database encryption at rest simpler and safer for everyone!

## Development Setup

```bash
git clone https://github.com/0xtan3/Lockdown.git
cd Lockdown
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

Run the checks before opening a PR:

```bash
python -m compileall -q src tests
PYTHONPATH=src:tests python -m unittest discover -s tests -v
```

## Architecture Quick Map

- `src/lockdown/config.py` — Pydantic v2 schema for `lockdown.yaml`
- `src/lockdown/system.py` — `CommandRunner` abstraction (`shell=False`, redaction, `--dry-run`)
- `src/lockdown/crypto/` — CSPRNG keys, `LDBK1`/`LDBK2` backup envelopes, `LuksManager`
- `src/lockdown/kms/` — Pluggable `KeyProvider` interface (`prompt`, `keyfile`, external stubs)
- `src/lockdown/engines/` — Database adapters (`postgresql`, `mongodb`, `mysql`, `supabase`, `generic`)
- `src/lockdown/infra/` — Provisioner, `systemd`, Docker Compose export, backups, `doctor`
- `src/lockdown/cli.py` — Click + Rich CLI

## Adding a Database Engine Adapter

1. Subclass `DatabaseEngine` in `src/lockdown/engines/<name>.py`.
2. Register it in `src/lockdown/engines/registry.py` and add the literal to `ServiceConfig.engine` in `src/lockdown/config.py`.
3. Add Docker Compose defaults in `src/lockdown/infra/compose.py` and binary checks in `src/lockdown/infra/doctor.py`.
4. Add unit tests using `FakeCommandRunner` from `tests/fakes.py`.

## Adding a KMS Provider

1. Subclass `KeyProvider` in `src/lockdown/kms/`.
2. Wire it into `build_key_provider()` in `src/lockdown/kms/plugins.py`.
3. Keep cloud SDKs in `[project.optional-dependencies]` so core installs stay lightweight.
4. Mock SDK calls in unit tests—never require live cloud credentials in CI.

## Security Guidelines for PRs

- Never pass passphrases or keys via CLI arguments, environment variables echoed to logs, or `shell=True`.
- Never write plaintext secrets to disk unless explicitly requested by the user, and always use atomic `0600` writes.
- Every mutating workflow must support `--dry-run` cleanly.
