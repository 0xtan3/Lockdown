"""Hardened Docker Compose generator backed by Lockdown-encrypted host volumes."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from jinja2 import Environment, PackageLoader, StrictUndefined, select_autoescape

from lockdown.config import InstanceConfig, LockdownConfig
from lockdown.engines.registry import get_engine

_DEFAULT_IMAGES: dict[str, str] = {
    "postgresql": "postgres:16-alpine",
    "mongodb": "mongo:7",
    "mysql": "mysql:8.0",
    "supabase": "supabase/postgres:15.8.1.060",
    "redis": "redis:7-alpine",
    "qdrant": "qdrant/qdrant:v1.12.1",
    "generic": "alpine:3.20",
}
_DEFAULT_SUPABASE_STORAGE_IMAGE = "supabase/storage-api:v1.11.13"


@dataclass(frozen=True)
class ComposeExport:
    """Paths written by `export-compose`."""

    compose_path: Path
    env_example_path: Path
    compose_content: str
    env_example_content: str


def _service_specs(instance: InstanceConfig) -> tuple[list[dict[str, Any]], list[str]]:
    engine = get_engine(instance.service)
    env_prefix = instance.name.upper().replace("-", "_")
    ver = instance.service.version
    if instance.service.engine == "supabase":
        db_image = str(
            instance.service.options.get("docker_image")
            or (f"supabase/postgres:{ver}" if ver else _DEFAULT_IMAGES["supabase"])
        )
        storage_image = str(
            instance.service.options.get("storage_image") or _DEFAULT_SUPABASE_STORAGE_IMAGE
        )
        base_host_dir = engine.data_dir_on_mount(Path(instance.volume.mount_point))
        db_name = f"{instance.name}-db"
        storage_name = f"{instance.name}-storage"
        db_spec: dict[str, Any] = {
            "name": db_name,
            "image": db_image,
            "port": engine.default_port(),
            "env_vars": {
                "POSTGRES_USER": f"${{{env_prefix}_USER:-postgres}}",
                "POSTGRES_PASSWORD": f"${{{env_prefix}_PASSWORD:?set in .env}}",
                "POSTGRES_DB": f"${{{env_prefix}_DB:-postgres}}",
                "JWT_SECRET": f"${{{env_prefix}_JWT_SECRET:?set in .env}}",
            },
            "host_data_dir": str(base_host_dir / "db" / "data"),
            "container_data_dir": engine.container_data_dir(),
            "depends_on": [],
            "healthcheck": {"test": '["CMD-SHELL", "pg_isready -U ${POSTGRES_USER:-postgres}"]'},
        }
        storage_spec: dict[str, Any] = {
            "name": storage_name,
            "image": storage_image,
            "port": None,
            "env_vars": {
                "DATABASE_URL": (
                    f"postgres://${{{env_prefix}_USER:-postgres}}:"
                    f"${{{env_prefix}_PASSWORD:?set in .env}}@{db_name}:5432/"
                    f"${{{env_prefix}_DB:-postgres}}"
                ),
                "ANON_KEY": f"${{{env_prefix}_ANON_KEY:?set in .env}}",
                "SERVICE_KEY": f"${{{env_prefix}_SERVICE_ROLE_KEY:?set in .env}}",
                "PGRST_JWT_SECRET": f"${{{env_prefix}_JWT_SECRET:?set in .env}}",
                "STORAGE_BACKEND": "file",
                "FILE_STORAGE_BACKEND_PATH": str(
                    instance.service.options.get("storage_container_dir", "/var/lib/storage")
                ),
            },
            "host_data_dir": str(base_host_dir / "storage"),
            "container_data_dir": str(
                instance.service.options.get("storage_container_dir", "/var/lib/storage")
            ),
            "depends_on": [db_name],
            "healthcheck": None,
        }
        env_lines = [
            f"{env_prefix}_USER=postgres",
            f"{env_prefix}_PASSWORD=CHANGE_ME_STRONG_PASSWORD",
            f"{env_prefix}_DB=postgres",
            f"{env_prefix}_JWT_SECRET=CHANGE_ME_MIN_32_CHAR_JWT_SECRET",
            f"{env_prefix}_ANON_KEY=CHANGE_ME_SUPABASE_ANON_KEY",
            f"{env_prefix}_SERVICE_ROLE_KEY=CHANGE_ME_SUPABASE_SERVICE_ROLE_KEY",
        ]
        return [db_spec, storage_spec], env_lines

    if instance.service.options.get("docker_image"):
        image = str(instance.service.options["docker_image"])
    elif instance.service.engine == "postgresql" and ver:
        image = f"postgres:{ver}-alpine"
    elif instance.service.engine == "mongodb" and ver:
        image = f"mongo:{ver}"
    elif instance.service.engine == "mysql" and ver:
        image = f"mysql:{ver}"
    elif instance.service.engine == "redis" and ver:
        image = f"redis:{ver}-alpine"
    elif instance.service.engine == "qdrant" and ver:
        image = f"qdrant/qdrant:{ver}"
    else:
        image = _DEFAULT_IMAGES[instance.service.engine]

    env_vars: dict[str, str] = {}
    env_lines = []
    healthcheck: dict[str, str] | None = None

    if instance.service.engine == "postgresql":
        env_vars = {
            "POSTGRES_USER": f"${{{env_prefix}_USER:-postgres}}",
            "POSTGRES_PASSWORD": f"${{{env_prefix}_PASSWORD:?set in .env}}",
            "POSTGRES_DB": f"${{{env_prefix}_DB:-app}}",
        }
        env_lines = [
            f"{env_prefix}_USER=postgres",
            f"{env_prefix}_PASSWORD=CHANGE_ME_STRONG_PASSWORD",
            f"{env_prefix}_DB=app",
        ]
        healthcheck = {"test": '["CMD-SHELL", "pg_isready -U ${POSTGRES_USER:-postgres}"]'}
    elif instance.service.engine == "mongodb":
        env_vars = {
            "MONGO_INITDB_ROOT_USERNAME": f"${{{env_prefix}_USER:-root}}",
            "MONGO_INITDB_ROOT_PASSWORD": f"${{{env_prefix}_PASSWORD:?set in .env}}",
        }
        env_lines = [
            f"{env_prefix}_USER=root",
            f"{env_prefix}_PASSWORD=CHANGE_ME_STRONG_PASSWORD",
        ]
        healthcheck = {"test": '["CMD", "mongosh", "--eval", "db.adminCommand(\'ping\')"]'}
    elif instance.service.engine == "mysql":
        env_vars = {
            "MYSQL_ROOT_PASSWORD": f"${{{env_prefix}_ROOT_PASSWORD:?set in .env}}",
            "MYSQL_DATABASE": f"${{{env_prefix}_DB:-app}}",
        }
        env_lines = [
            f"{env_prefix}_ROOT_PASSWORD=CHANGE_ME_STRONG_PASSWORD",
            f"{env_prefix}_DB=app",
        ]
        healthcheck = {"test": '["CMD", "mysqladmin", "ping", "-h", "localhost"]'}
    elif instance.service.engine == "redis":
        env_vars = {}
        healthcheck = {"test": '["CMD", "redis-cli", "ping"]'}
    elif instance.service.engine == "qdrant":
        env_vars = {}
        healthcheck = {
            "test": f'["CMD-SHELL", "wget -qO- http://127.0.0.1:{engine.default_port()}/healthz || exit 1"]'
        }

    host_data_dir = str(engine.data_dir_on_mount(Path(instance.volume.mount_point)))
    spec: dict[str, Any] = {
        "name": instance.name,
        "image": image,
        "port": engine.default_port(),
        "env_vars": env_vars,
        "host_data_dir": host_data_dir,
        "container_data_dir": engine.container_data_dir(),
        "depends_on": [],
        "healthcheck": healthcheck,
    }
    return [spec], env_lines


def export_compose(
    config: LockdownConfig,
    output_dir: Path,
    *,
    instance_name: str | None = None,
) -> ComposeExport:
    """Render and write `docker-compose.yml` and `.env.example` for selected instances."""
    selected = config.select_instances(instance_name)
    specs: list[dict[str, Any]] = []
    env_lines = ["# Copy to .env and fill in strong secrets (never commit .env)."]
    for inst in selected:
        inst_specs, inst_env = _service_specs(inst)
        specs.extend(inst_specs)
        if inst_env:
            env_lines.append("")
            env_lines.append(f"# {inst.name} ({inst.service.engine})")
            env_lines.extend(inst_env)

    env = Environment(
        loader=PackageLoader("lockdown", "templates"),
        undefined=StrictUndefined,
        autoescape=select_autoescape(["html", "xml"]),
        keep_trailing_newline=True,
    )
    compose_content = env.get_template("docker-compose.yml.j2").render(services=specs)
    env_example_content = "\n".join(env_lines) + "\n"

    output_dir.mkdir(parents=True, exist_ok=True)
    compose_path = output_dir / "docker-compose.yml"
    env_example_path = output_dir / ".env.example"
    compose_path.write_text(compose_content, encoding="utf-8")
    env_example_path.write_text(env_example_content, encoding="utf-8")

    return ComposeExport(
        compose_path=compose_path,
        env_example_path=env_example_path,
        compose_content=compose_content,
        env_example_content=env_example_content,
    )
