"""Dataset package: built-in templates and external corpus loaders."""
from __future__ import annotations

from . import builtin  # noqa: F401
from .loaders import available_sources, load_source

__all__ = ["builtin", "load_source", "available_sources"]
