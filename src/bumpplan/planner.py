"""Turn a solver result into a report: change table, cleared advisories and open advisories."""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass, field

from packaging.requirements import Requirement
from packaging.version import Version

from bumpplan.core import Core, minimal_core
from bumpplan.env import Environment
from bumpplan.index import Index
from bumpplan.osv import Advisory
from bumpplan.solver import Objective, PlanError, Problem


@dataclass(frozen=True)
class Change:
    package: str
    old: Version | None
    new: Version | None
    kind: str
    cleared: tuple[str, ...]


@dataclass(frozen=True)
class OpenItem:
    advisory: str
    package: str
    version: Version
    reason: str  # no-fix-published | conflict | trade-off
    core: tuple[str, ...] = ()
    reopens: tuple[str, ...] = ()


@dataclass
class PlanReport:
    env: Environment
    objective: Objective
    pins: dict[str, Version]
    changes: list[Change]
    cleared: list[str]
    open: list[OpenItem]
    cores: dict[str, Core] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "environment": {"python": self.env.python, "platform": self.env.platform.lower()},
            "objective": self.objective._asdict(),
            "changes": [
                {
                    "package": c.package,
                    "from": str(c.old) if c.old else None,
                    "to": str(c.new) if c.new else None,
                    "bump": c.kind,
                    "advisories_cleared": list(c.cleared),
                }
                for c in self.changes
            ],
            "cleared": self.cleared,
            "open": [
                {
                    "advisory": o.advisory,
                    "package": o.package,
                    "version": str(o.version),
                    "reason": o.reason,
                    "core": list(o.core),
                    "reopens": list(o.reopens),
                }
                for o in self.open
            ],
            "pins": {name: str(v) for name, v in sorted(self.pins.items())},
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, sort_keys=True) + "\n"


def bump_kind(old: Version | None, new: Version | None) -> str:
    """patch, minor, major, added, removed or downgrade."""
    if old is None:
        return "added"
    if new is None:
        return "removed"
    if new < old:
        return "downgrade"
    if new.major != old.major:
        return "major"
    if new.minor != old.minor:
        return "minor"
    return "patch"


def make_plan(
    index: Index,
    direct: Iterable[Requirement],
    lock: dict[str, Version],
    advisories: Iterable[Advisory],
    env: Environment,
    *,
    allow_downgrade: bool = False,
) -> PlanReport:
    """Compute the optimal plan and explain every advisory it leaves open."""
    advisories = sorted(advisories, key=lambda a: a.id)
    problem = Problem(index, direct, lock, advisories, env, allow_downgrade=allow_downgrade)
    solution = problem.solve()
    if solution is None:
        raise PlanError(
            "no assignment satisfies the direct requirements and dependency constraints"
        )
    by_id = {a.id: a for a in advisories}
    planned = solution.versions

    def hits(versions: dict[str, Version]) -> dict[str, set[str]]:
        found: dict[str, set[str]] = {}
        for name, version in versions.items():
            for advisory in advisories:
                if advisory.affects(name, version):
                    found.setdefault(advisory.id, set()).add(name)
        return found

    before, after = hits(lock), hits(planned)
    cleared = sorted(set(before) - set(after))

    changes = []
    for name in sorted(set(lock) | set(planned)):
        old, new = lock.get(name), planned.get(name)
        if old == new:
            continue
        gone = tuple(a for a in cleared if old is not None and by_id[a].affects(name, old))
        changes.append(Change(name, old, new, bump_kind(old, new), gone))

    versions = index.versions()
    usable = {
        name: [
            v
            for i, v in enumerate(versions[name])
            if not index.releases(name)[i].yanked
            and (allow_downgrade or name not in lock or v >= lock[name])
        ]
        for name in versions
    }
    open_items: list[OpenItem] = []
    cores: dict[str, Core] = {}
    for advisory_id in sorted(after):
        advisory = by_id[advisory_id]
        if not advisory.has_published_fix(versions, usable):
            reason, chain, reopens = "no-fix-published", (), ()
        else:
            core = minimal_core(problem, advisory)
            if core is not None:
                cores[advisory_id] = core
                reason, chain, reopens = "conflict", core.chain, ()
            else:
                alternative = problem.solve(forbid=advisory_id)
                alt_hits = hits(alternative.versions) if alternative else {}
                reason, chain = "trade-off", ()
                reopens = tuple(sorted(set(alt_hits) - set(after)))
        for name in sorted(after[advisory_id]):
            open_items.append(OpenItem(advisory_id, name, planned[name], reason, chain, reopens))
    return PlanReport(env, solution.objective, planned, changes, cleared, open_items, cores)
