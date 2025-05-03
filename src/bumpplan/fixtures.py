"""Locations of the bundled, fictional fixtures (index, advisories and three service locks)."""

from __future__ import annotations

from pathlib import Path

DATA = Path(__file__).parent / "data"
SERVICES = ("claims-api", "docs-render", "fraud-score")


def index_path() -> Path:
    return DATA / "index.json"


def advisories_dir() -> Path:
    return DATA / "advisories"


def service_dir(name: str) -> Path:
    if name not in SERVICES:
        raise ValueError(f"unknown service {name!r} (known: {', '.join(SERVICES)})")
    return DATA / name


def project_path(name: str) -> Path:
    return service_dir(name) / "pyproject.toml"


def lock_path(name: str, kind: str = "requirements.txt") -> Path:
    return service_dir(name) / kind
