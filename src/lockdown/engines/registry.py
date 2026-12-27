"""Engine adapter registry and factory."""

from __future__ import annotations

from lockdown.config import ServiceConfig
from lockdown.engines.base import DatabaseEngine
from lockdown.engines.generic import GenericEngine
from lockdown.engines.mongodb import MongoDBEngine
from lockdown.engines.mysql import MySQLEngine
from lockdown.engines.postgresql import PostgreSQLEngine
from lockdown.engines.qdrant import QdrantEngine
from lockdown.engines.redis import RedisEngine
from lockdown.engines.supabase import SupabaseEngine
from lockdown.errors import EngineError
from lockdown.system import detect_os_family

_ENGINE_CLASSES: dict[str, type[DatabaseEngine]] = {
    "postgresql": PostgreSQLEngine,
    "mongodb": MongoDBEngine,
    "mysql": MySQLEngine,
    "supabase": SupabaseEngine,
    "redis": RedisEngine,
    "qdrant": QdrantEngine,
    "generic": GenericEngine,
}


def list_engines() -> list[str]:
    """Return supported engine identifiers."""
    return list(_ENGINE_CLASSES.keys())


def get_engine(service: ServiceConfig, *, os_family: str | None = None) -> DatabaseEngine:
    """Instantiate the matching DatabaseEngine adapter for service."""
    cls = _ENGINE_CLASSES.get(service.engine)
    if cls is None:
        raise EngineError(
            f"Unsupported engine '{service.engine}'. Choose from: {', '.join(_ENGINE_CLASSES)}."
        )
    family = os_family or detect_os_family()
    return cls(service, os_family=family)
