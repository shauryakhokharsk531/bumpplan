"""OSV advisory evaluation for the PyPI ecosystem.

Only ``ECOSYSTEM`` ranges and explicit ``versions`` lists are understood. Events are processed in
PEP 440 order; ``introduced: "0"`` means every earlier version. Withdrawn advisories affect nothing.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

_RANK = {"introduced": 0, "fixed": 1, "last_affected": 2}


def _parse(text: str) -> Version | None:
    try:
        return Version(text)
    except InvalidVersion:
        return None


@dataclass(frozen=True)
class VersionRange:
    """One OSV ECOSYSTEM range: a list of (kind, version) events."""

    events: tuple[tuple[str, Version], ...]

    def contains(self, version: Version) -> bool:
        affected = False
        for kind, event_version in self.events:
            if kind == "introduced" and version >= event_version:
                affected = True
            elif kind == "fixed" and version >= event_version:
                affected = False
            elif kind == "last_affected" and version > event_version:
                affected = False
        return affected

    def fixed_versions(self) -> tuple[Version, ...]:
        return tuple(v for kind, v in self.events if kind == "fixed")

    def describe(self) -> str:
        parts: list[str] = []
        lower: str | None = None
        for kind, v in self.events:
            if kind == "introduced":
                lower = None if v == Version("0") else f">={v}"
            else:
                upper = f"<{v}" if kind == "fixed" else f"<={v}"
                parts.append(",".join(x for x in (lower, upper) if x))
                lower = None
        if lower is not None or not parts:
            parts.append(lower or "*")
        return " | ".join(parts)


@dataclass(frozen=True)
class AffectedPackage:
    name: str
    ranges: tuple[VersionRange, ...] = ()
    versions: frozenset[Version] = frozenset()

    def affects(self, version: Version) -> bool:
        return version in self.versions or any(r.contains(version) for r in self.ranges)

    def describe(self) -> str:
        parts = [r.describe() for r in self.ranges]
        parts += [f"=={v}" for v in sorted(self.versions)]
        return " | ".join(parts) if parts else "none"


@dataclass(frozen=True)
class Advisory:
    id: str
    summary: str = ""
    withdrawn: bool = False
    aliases: tuple[str, ...] = ()
    affected: tuple[AffectedPackage, ...] = field(default=())

    @property
    def packages(self) -> frozenset[str]:
        return frozenset(a.name for a in self.affected)

    def affects(self, name: str, version: Version) -> bool:
        """True when this advisory marks ``name`` at ``version`` as affected."""
        if self.withdrawn:
            return False
        name = canonicalize_name(name)
        return any(a.name == name and a.affects(version) for a in self.affected)

    def describe(self, name: str) -> str:
        name = canonicalize_name(name)
        parts = [a.describe() for a in self.affected if a.name == name]
        return " | ".join(parts) if parts else "none"

    def has_published_fix(
        self,
        index_versions: dict[str, Sequence[Version]],
        usable: dict[str, Sequence[Version]] | None = None,
    ) -> bool:
        """Whether some affected package has a fix the plan could actually use.

        ``index_versions`` is everything the index holds. ``usable`` (default: the same) is the
        subset a plan may choose, which excludes yanked releases and, unless downgrades are
        allowed, versions below the lock. A ``fixed`` event counts when a usable version at or
        above it is unaffected. Otherwise (``last_affected`` or a version list) a fix exists when
        a usable version above every affected release in the index is unaffected.
        """
        for entry in self.affected:
            candidates = [v for v in (usable or index_versions).get(entry.name, ())]
            fixed = [v for r in entry.ranges for v in r.fixed_versions()]
            if fixed and any(v >= min(fixed) and not entry.affects(v) for v in candidates):
                return True
            known = [v for v in index_versions.get(entry.name, ()) if entry.affects(v)]
            if known and any(v > max(known) and not entry.affects(v) for v in candidates):
                return True
        return False


def parse_advisory(record: dict) -> Advisory:
    """Build an :class:`Advisory` from one OSV JSON record."""
    entries: list[AffectedPackage] = []
    for item in record.get("affected", []):
        package = item.get("package", {})
        if package.get("ecosystem") != "PyPI" or "name" not in package:
            continue
        ranges: list[VersionRange] = []
        for raw in item.get("ranges", []):
            if raw.get("type") != "ECOSYSTEM":
                continue
            events: list[tuple[str, Version]] = []
            for event in raw.get("events", []):
                for kind in _RANK:
                    if kind in event and (version := _parse(str(event[kind]))) is not None:
                        events.append((kind, version))
            events.sort(key=lambda e: (e[1], _RANK[e[0]]))
            ranges.append(VersionRange(tuple(events)))
        versions = frozenset(v for text in item.get("versions", []) if (v := _parse(text)))
        entries.append(AffectedPackage(canonicalize_name(package["name"]), tuple(ranges), versions))
    return Advisory(
        id=record["id"],
        summary=record.get("summary", ""),
        withdrawn=bool(record.get("withdrawn")),
        aliases=tuple(record.get("aliases", [])),
        affected=tuple(entries),
    )


def load_advisories(directory: Path) -> list[Advisory]:
    """Read every ``*.json`` OSV record in a directory, ordered by advisory id."""
    found = [parse_advisory(json.loads(p.read_text())) for p in sorted(directory.glob("*.json"))]
    return sorted(found, key=lambda a: a.id)


def affecting(advisories: Iterable[Advisory], name: str, version: Version) -> frozenset[str]:
    """Ids of the advisories that affect one package version."""
    return frozenset(a.id for a in advisories if a.affects(name, version))
