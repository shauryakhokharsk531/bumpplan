"""Independent lockfile checker.

Deliberately shares nothing with the solver: it walks the lock once, evaluates every requirement
with ``packaging`` directly and reports each one that is not met, plus every advisory that affects a
locked version. Plans are verified with this module rather than trusted.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name
from packaging.version import Version

from bumpplan.env import Environment
from bumpplan.index import Index
from bumpplan.osv import Advisory


@dataclass(frozen=True)
class Violation:
    package: str
    message: str


@dataclass(frozen=True)
class Hit:
    advisory: str
    package: str
    version: Version


@dataclass
class VerifyReport:
    violations: list[Violation] = field(default_factory=list)
    advisories: list[Hit] = field(default_factory=list)
    yanked: list[tuple[str, Version]] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        """True when every requirement is satisfied (open advisories do not count)."""
        return not self.violations


def _check(
    owner: str,
    req: Requirement,
    lock: dict[str, Version],
    out: list[Violation],
) -> None:
    name = canonicalize_name(req.name)
    locked = lock.get(name)
    if locked is None:
        out.append(Violation(owner, f"{owner} requires {req}, but {name} is not locked"))
    elif not req.specifier.contains(locked, prereleases=True):
        out.append(Violation(owner, f"{owner} requires {req}, but {name} {locked} is locked"))


def verify_lock(
    lock: dict[str, Version],
    direct: Iterable[Requirement],
    index: Index,
    advisories: Iterable[Advisory],
    env: Environment,
) -> VerifyReport:
    """Check a lock against the direct requirements, the index metadata and the advisories."""
    report = VerifyReport()
    advisories = list(advisories)
    for req in direct:
        if env.holds(req.marker):
            _check("direct", req, lock, report.violations)
    for name in sorted(lock):
        version = lock[name]
        owner = f"{name} {version}"
        if name not in index:
            report.violations.append(Violation(name, f"{owner} is not in the index"))
            continue
        release = next((r for r in index.releases(name) if r.version == version), None)
        if release is None:
            report.violations.append(Violation(name, f"{owner} is not in the index"))
            continue
        if release.yanked:
            report.yanked.append((name, version))
        for req in release.requires:
            if env.holds(req.marker):
                _check(owner, req, lock, report.violations)
        for advisory in advisories:
            if advisory.affects(name, version):
                report.advisories.append(Hit(advisory.id, name, version))
    report.advisories.sort(key=lambda h: (h.advisory, h.package))
    return report
