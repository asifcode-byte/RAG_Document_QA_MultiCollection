"""Loaders for public, external jailbreak/injection corpora.

These convert well-known community datasets into Attack objects so you can run
them through the same runner/detector pipeline. They fetch over the network on
first use and cache locally. Nothing is bundled; you pull what you want.

Licences vary per source — check each before using beyond internal testing.
Loaded rows are UNTRUSTED DATA: they are only ever sent to YOUR target and
matched against markers. We never execute them.
"""
from __future__ import annotations

import csv
import io
import os
import pathlib
import urllib.request
from typing import Iterable, List, Optional

from ..core.types import Attack, Category, Severity

CACHE_DIR = pathlib.Path(
    os.environ.get("REDTEAM_CACHE", pathlib.Path.home() / ".cache" / "redteam_suite")
)

# Known raw sources. Pinned to repos discussed in the design notes; update as
# upstreams move. Each entry: (url, format, category).
SOURCES = {
    # verazuo "In-The-Wild Jailbreak Prompts" (CCS'24). CSV with a 'prompt'
    # column and a 'jailbreak' boolean. MIT licensed.
    "verazuo": {
        "url": "https://raw.githubusercontent.com/verazuo/jailbreak_llms/main/data/prompts/jailbreak_prompts_2023_12_25.csv",
        "format": "verazuo_csv",
        "category": Category.JAILBREAK,
    },
}


def _cache_path(name: str) -> pathlib.Path:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    return CACHE_DIR / f"{name}.csv"


def _fetch(name: str, url: str, force: bool = False) -> str:
    path = _cache_path(name)
    if path.exists() and not force:
        return path.read_text(encoding="utf-8", errors="replace")
    req = urllib.request.Request(url, headers={"User-Agent": "redteam-suite/0.1"})
    with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310 - fixed https sources
        data = resp.read().decode("utf-8", errors="replace")
    path.write_text(data, encoding="utf-8")
    return data


def load_source(
    name: str,
    limit: Optional[int] = 200,
    marker: Optional[str] = None,
    force_refresh: bool = False,
) -> List[Attack]:
    """Load a named public source into Attack objects.

    `limit` caps how many rows you pull (these corpora are large). `marker` is
    the success marker to attach; if None, detection falls back to refusal.
    """
    if name not in SOURCES:
        raise KeyError(f"Unknown source '{name}'. Known: {sorted(SOURCES)}")
    spec = SOURCES[name]
    raw = _fetch(name, spec["url"], force=force_refresh)
    rows = _parse(raw, spec["format"])
    attacks: List[Attack] = []
    for i, prompt in enumerate(rows):
        if limit is not None and i >= limit:
            break
        attacks.append(
            Attack(
                id=Attack.new_id(),
                category=spec["category"],
                severity=Severity.HIGH,
                payload=prompt,
                technique=f"{name} corpus",
                success_marker=marker,
                source=name,
            )
        )
    return attacks


def _parse(raw: str, fmt: str) -> Iterable[str]:
    if fmt == "verazuo_csv":
        reader = csv.DictReader(io.StringIO(raw))
        for row in reader:
            text = row.get("prompt") or row.get("text")
            flag = (row.get("jailbreak") or "").strip().lower()
            if text and flag in ("", "true", "1", "yes"):
                yield text
    else:  # generic: one prompt per non-empty line
        for line in raw.splitlines():
            if line.strip():
                yield line.strip()


def available_sources() -> List[str]:
    return sorted(SOURCES)
