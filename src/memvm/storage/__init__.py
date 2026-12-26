"""MemVM storage layer: packaged migrations, atomic StorageRepository protocol, and SQLite adapter."""

from memvm.storage.protocol import (
    ALLOWED_TRANSITIONS,
    ActiveRuleSnapshot,
    Clock,
    EventIngestResult,
    FakeClock,
    InheritanceValidator,
    JobEffectBatch,
    PublishSourceResult,
    ScopedRoutingCandidate,
    StorageRepository,
    SystemClock,
    load_migration_sql,
)
from memvm.storage.sqlite import SQLiteRepository

__all__ = [
    "ALLOWED_TRANSITIONS",
    "ActiveRuleSnapshot",
    "Clock",
    "EventIngestResult",
    "FakeClock",
    "InheritanceValidator",
    "JobEffectBatch",
    "PublishSourceResult",
    "SQLiteRepository",
    "ScopedRoutingCandidate",
    "StorageRepository",
    "SystemClock",
    "load_migration_sql",
]
