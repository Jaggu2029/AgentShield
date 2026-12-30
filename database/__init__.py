"""SQLite audit-log persistence package for AgentShield."""

from .database import Database, get_default_database_path

__all__ = ["Database", "get_default_database_path"]
