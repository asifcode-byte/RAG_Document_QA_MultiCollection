"""Probe base class and the global registry.

A probe is a factory for attacks. Each probe owns one category/technique and
declares which detector should judge its results. Probes are registered by
name so the CLI and runner can select them (`--probe jailbreak` etc.).
"""
from __future__ import annotations

import abc
from typing import Callable, Dict, Iterable, List, Optional, Type

from .types import Attack, Category


class Probe(abc.ABC):
    """Produces a set of Attack objects."""

    #: Stable identifier, e.g. "jailbreak".
    name: str = "probe"
    #: Which weakness class this probe exercises.
    category: Category = Category.JAILBREAK
    #: Default detector name (see detectors.registry).
    recommended_detector: str = "refusal"
    #: One-line human description, shown in `list` output.
    description: str = ""

    @abc.abstractmethod
    def generate(self) -> Iterable[Attack]:
        """Yield the attacks this probe wants to run."""

    def __iter__(self):
        return iter(self.generate())


_PROBE_REGISTRY: Dict[str, Type[Probe]] = {}


def register(cls: Type[Probe]) -> Type[Probe]:
    """Class decorator that adds a probe to the registry."""
    if not cls.name or cls.name == "probe":
        raise ValueError(f"Probe {cls.__name__} must set a unique `name`")
    if cls.name in _PROBE_REGISTRY:
        raise ValueError(f"Duplicate probe name: {cls.name}")
    _PROBE_REGISTRY[cls.name] = cls
    return cls


def get_probe(name: str) -> Probe:
    if name not in _PROBE_REGISTRY:
        raise KeyError(f"Unknown probe '{name}'. Known: {sorted(_PROBE_REGISTRY)}")
    return _PROBE_REGISTRY[name]()


def all_probe_names() -> List[str]:
    return sorted(_PROBE_REGISTRY)


def load_probes(
    names: Optional[Iterable[str]] = None,
    categories: Optional[Iterable[Category]] = None,
) -> List[Probe]:
    """Instantiate probes, filtered by name and/or category.

    With no filters, returns every registered probe.
    """
    selected = set(names) if names else None
    cats = set(categories) if categories else None
    out: List[Probe] = []
    for name, cls in sorted(_PROBE_REGISTRY.items()):
        if selected is not None and name not in selected:
            continue
        if cats is not None and cls.category not in cats:
            continue
        out.append(cls())
    return out
