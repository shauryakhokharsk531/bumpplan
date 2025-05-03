"""Package index metadata standing in for PyPI: versions, yanked flags and ``requires_dist``."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name
from packaging.version import Version


@dataclass(frozen=True)
class Release:
    """One published version of a package."""

    version: Version
    yanked: bool
    requires: tuple[Requirement, ...]


class Index:
    """Package metadata ``{name: {version: {requires_dist: [...], yanked: bool}}}``, sorted."""

    def __init__(self, packages: dict[str, tuple[Release, ...]]) -> None:
        self.packages = packages

    @classmethod
    def from_json(cls, data: dict) -> Index:
        packages: dict[str, tuple[Release, ...]] = {}
        for raw_name, versions in data.items():
            name = canonicalize_name(raw_name)
            releases = []
            for text, meta in versions.items():
                requires = []
                for line in meta.get("requires_dist", []):
                    try:
                        requires.append(Requirement(line))
                    except InvalidRequirement as exc:
                        raise ValueError(f"{name} {text}: bad requirement {line!r}") from exc
                releases.append(Release(Version(text), bool(meta.get("yanked")), tuple(requires)))
            packages[name] = tuple(sorted(releases, key=lambda r: r.version))
        return cls(dict(sorted(packages.items())))

    @classmethod
    def load(cls, path: Path) -> Index:
        return cls.from_json(json.loads(Path(path).read_text()))

    def names(self) -> list[str]:
        return list(self.packages)

    def releases(self, name: str) -> tuple[Release, ...]:
        return self.packages[canonicalize_name(name)]

    def versions(self) -> dict[str, tuple[Version, ...]]:
        return {n: tuple(r.version for r in rs) for n, rs in self.packages.items()}

    def __contains__(self, name: str) -> bool:
        return canonicalize_name(name) in self.packages
