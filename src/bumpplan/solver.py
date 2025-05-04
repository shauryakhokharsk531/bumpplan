"""Optimal upgrade search.

A plan assigns a version, or absence, to every package. It is valid when

* every direct requirement (markers evaluated) is met,
* every chosen version's ``requires_dist`` (markers evaluated) is met by a chosen package,
* the chosen packages are exactly those reachable from the direct requirements,
* no yanked version is newly chosen, and no pinned package is downgraded (unless allowed).

Valid plans are ordered lexicographically by

1. the number of advisories that affect the plan,
2. the number of major-version changes,
3. the number of packages changed (added, removed or re-versioned),
4. the total version distance (index distance in each package's sorted version list; a package
   with no pin is measured from its newest non-yanked version),

and then, to make the optimum unique, by the chosen version indices compared in package-name order
(an absent package sorts first). The search is depth-first backtracking with forward checking,
fail-first variable ordering, candidates tried nearest-to-the-pin first, and branch-and-bound on
component-wise lower bounds of the objective.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import NamedTuple

from packaging.requirements import Requirement
from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name
from packaging.version import Version

from bumpplan.env import Environment
from bumpplan.index import Index
from bumpplan.osv import Advisory


class PlanError(ValueError):
    """The inputs are inconsistent (for example a locked package missing from the index)."""


class Objective(NamedTuple):
    advisories: int
    major_bumps: int
    packages_changed: int
    version_distance: int


@dataclass(frozen=True)
class Edge:
    """``owner`` at version index ``version`` requires ``dep`` within ``spec``."""

    owner: str
    version: int
    slot: int
    dep: str
    spec: SpecifierSet
    text: str

    @property
    def key(self) -> tuple:
        return ("edge", self.owner, self.version, self.slot)


@dataclass(frozen=True)
class Direct:
    """A direct requirement of the project."""

    slot: int
    name: str
    spec: SpecifierSet
    text: str

    @property
    def key(self) -> tuple:
        return ("direct", self.slot)


@dataclass(frozen=True)
class Implicit:
    """A rule the solver applies without being told: ``name`` at version index ``version`` is
    out of bounds because it is yanked (``kind == "yanked"``) or below the lock
    (``kind == "downgrade"``)."""

    kind: str
    name: str
    version: int
    text: str

    @property
    def key(self) -> tuple:
        return (self.kind, self.name, self.version)


@dataclass(frozen=True)
class Solution:
    versions: dict[str, Version]
    objective: Objective


def _bits(mask: int) -> Iterator[int]:
    while mask:
        low = mask & -mask
        yield low.bit_length() - 1
        mask ^= low


class Problem:
    """Everything the search needs, with markers already evaluated for the target environment."""

    def __init__(
        self,
        index: Index,
        direct: Iterable[Requirement],
        pins: dict[str, Version],
        advisories: Iterable[Advisory],
        env: Environment,
        *,
        allow_downgrade: bool = False,
    ) -> None:
        self.env = env
        self.allow_downgrade = allow_downgrade
        self.names = index.names()
        self.versions = index.versions()
        self.yanked = {n: tuple(r.yanked for r in index.releases(n)) for n in self.names}
        self.advisories = sorted(advisories, key=lambda a: a.id)
        self.pins: dict[str, Version] = dict(sorted(pins.items()))
        self.pin_index: dict[str, int] = {}
        for name, version in self.pins.items():
            if name not in index:
                raise PlanError(f"locked package {name} is not in the index")
            if version not in self.versions[name]:
                raise PlanError(f"locked {name}=={version} is not in the index")
            self.pin_index[name] = self.versions[name].index(version)
        self.adv: dict[str, tuple[frozenset[str], ...]] = {
            n: tuple(
                frozenset(a.id for a in self.advisories if a.affects(n, v))
                for v in self.versions[n]
            )
            for n in self.names
        }
        owners: dict[str, set[str]] = {}
        for n in self.names:
            for found in self.adv[n]:
                for advisory_id in found:
                    owners.setdefault(advisory_id, set()).add(n)
        shared = {a for a, who in owners.items() if len(who) > 1}
        self.shared: dict[str, tuple[frozenset[str], ...]] = {
            n: tuple(found & shared for found in self.adv[n]) for n in self.names
        }
        self.local: dict[str, tuple[int, ...]] = {
            n: tuple(len(found - shared) for found in self.adv[n]) for n in self.names
        }
        self.edges: dict[str, tuple[tuple[Edge, ...], ...]] = {}
        for name in self.names:
            per_version = []
            for vi, release in enumerate(index.releases(name)):
                per_version.append(
                    tuple(
                        Edge(name, vi, slot, canonicalize_name(r.name), r.specifier, _text(r))
                        for slot, r in enumerate(release.requires)
                        if env.holds(r.marker)
                    )
                )
            self.edges[name] = tuple(per_version)
        self.direct = tuple(
            Direct(slot, canonicalize_name(r.name), r.specifier, _text(r))
            for slot, r in enumerate(direct)
            if env.holds(r.marker)
        )
        self._masks: dict[tuple[str, str], int] = {}
        self._build_costs()

    # -- cost tables ---------------------------------------------------------------------------

    def _build_costs(self) -> None:
        self.dist: dict[str, tuple[int, ...]] = {}
        self.major: dict[str, tuple[int, ...]] = {}
        self.change: dict[str, tuple[int, ...]] = {}
        for name in self.names:
            versions = self.versions[name]
            pin = self.pin_index.get(name)
            if pin is None:
                live = [i for i, y in enumerate(self.yanked[name]) if not y]
                ref = live[-1] if live else len(versions) - 1
                self.dist[name] = tuple(abs(i - ref) for i in range(len(versions)))
                self.major[name] = (0,) * len(versions)
                self.change[name] = (1,) * len(versions)
            else:
                self.dist[name] = tuple(abs(i - pin) for i in range(len(versions)))
                pin_major = versions[pin].major
                self.major[name] = tuple(int(v.major != pin_major) for v in versions)
                self.change[name] = tuple(int(i != pin) for i in range(len(versions)))

    def mask(self, name: str, spec: SpecifierSet) -> int:
        """Bitmask of the versions of ``name`` that satisfy ``spec`` (prereleases included)."""
        key = (name, str(spec))
        if key not in self._masks:
            bits = 0
            for i, v in enumerate(self.versions.get(name, ())):
                if spec.contains(v, prereleases=True):
                    bits |= 1 << i
            self._masks[key] = bits
        return self._masks[key]

    # -- solving ---------------------------------------------------------------------------------

    def solve(
        self,
        *,
        optimize: bool = True,
        forbid: str | None = None,
        dropped: frozenset[tuple] = frozenset(),
    ) -> Solution | None:
        """The optimal plan, or any valid plan when ``optimize`` is false; ``None`` if none exists.

        ``forbid`` rules out every version the given advisory affects. ``dropped`` holds constraint
        keys (see :attr:`Edge.key`, :attr:`Direct.key` and :attr:`Implicit.key`) that are ignored.
        """
        return _Search(self, optimize, forbid, dropped).run()

    def implicit_constraints(self) -> list[Implicit]:
        """Every version the solver rules out on its own: yanked releases other than the locked
        one, and (unless downgrades are allowed) releases below the lock."""
        found = []
        for name in self.names:
            pin = self.pin_index.get(name)
            for i, version in enumerate(self.versions[name]):
                if self.yanked[name][i] and i != pin:
                    found.append(Implicit("yanked", name, i, f"{name} {version} is yanked"))
                elif pin is not None and i < pin and not self.allow_downgrade:
                    locked = self.versions[name][pin]
                    found.append(
                        Implicit(
                            "downgrade", name, i, f"{name} {version} is below the locked {locked}"
                        )
                    )
        return found

    def package_sets(self) -> dict[str, frozenset[str]]:
        """For each package, the packages any of its versions can require (markers evaluated)."""
        return {n: frozenset(e.dep for per_v in self.edges[n] for e in per_v) for n in self.names}


def _text(req: Requirement) -> str:
    return str(req)


class _Search:
    def __init__(
        self, problem: Problem, optimize: bool, forbid: str | None, dropped: frozenset[tuple]
    ) -> None:
        self.p = problem
        self.optimize = optimize
        self.dropped = dropped
        self.best_key: tuple | None = None
        self.best_assign: dict[str, int] | None = None
        self.edge_masks: dict[tuple, int] = {}
        self.base = self._base_domains(forbid)
        self.floor_cache: dict[
            tuple[str, int], tuple[tuple[int, int, int, int], frozenset[str]]
        ] = {}

    def _edges(self, name: str, vi: int) -> Iterator[Edge]:
        for edge in self.p.edges[name][vi]:
            if edge.key not in self.dropped:
                yield edge

    def _edge_mask(self, edge: Edge) -> int:
        if edge.key not in self.edge_masks:
            self.edge_masks[edge.key] = self.p.mask(edge.dep, edge.spec)
        return self.edge_masks[edge.key]

    def _base_domains(self, forbid: str | None) -> dict[str, int]:
        p = self.p
        base: dict[str, int] = {}
        for name in p.names:
            pin = p.pin_index.get(name)
            bits = 0
            for i in range(len(p.versions[name])):
                if p.yanked[name][i] and i != pin and ("yanked", name, i) not in self.dropped:
                    continue
                if (
                    pin is not None
                    and i < pin
                    and not p.allow_downgrade
                    and ("downgrade", name, i) not in self.dropped
                ):
                    continue
                if forbid is not None and forbid in p.adv[name][i]:
                    continue
                bits |= 1 << i
            base[name] = bits
        changed = True
        while changed:
            changed = False
            for name in p.names:
                for i in _bits(base[name]):
                    if any(
                        not (self._edge_mask(e) & base.get(e.dep, 0)) for e in self._edges(name, i)
                    ):
                        base[name] &= ~(1 << i)
                        changed = True
        return base

    def run(self) -> Solution | None:
        p = self.p
        dom: dict[str, int] = {}
        for d in p.direct:
            if d.key in self.dropped:
                continue
            if d.name not in p.versions:
                return None
            dom[d.name] = dom.get(d.name, self.base[d.name]) & p.mask(d.name, d.spec)
            if not dom[d.name]:
                return None
        propagated = self._propagate({}, dom)
        if propagated is None:
            return None
        self._node({}, propagated)
        if self.best_assign is None or self.best_key is None:
            return None
        versions = {n: p.versions[n][i] for n, i in sorted(self.best_assign.items())}
        return Solution(versions, Objective(*self.best_key[0]))

    # -- branch and bound ----------------------------------------------------------------------

    def _node(self, assign: dict[str, int], dom: dict[str, int]) -> bool:
        pending = [n for n in dom if n not in assign]
        if not pending:
            return self._leaf(assign)
        if (
            self.optimize
            and self.best_key is not None
            and self._bound(assign, dom, pending) > (self.best_key[0])
        ):
            return False
        pick = min(pending, key=lambda n: self._order(n, dom[n]))
        dist = self.p.dist[pick]
        for i in sorted(_bits(dom[pick]), key=lambda i: (dist[i], -i)):
            child = self._assign(assign, dom, pick, i)
            if child is not None and self._node(*child) and not self.optimize:
                return True
        return False

    def _order(self, name: str, mask: int) -> tuple[int, int, str]:
        """Branch first on packages that must change, then on the smallest domains."""
        vector, _ = self._floor(name, mask)
        return (0 if any(vector) else 1, mask.bit_count(), name)

    def _assign(
        self, assign: dict[str, int], dom: dict[str, int], name: str, vi: int
    ) -> tuple[dict[str, int], dict[str, int]] | None:
        new_assign = {**assign, name: vi}
        new_dom = dict(dom)
        for edge in self._edges(name, vi):
            mask = self._edge_mask(edge)
            if edge.dep in new_assign:
                if not (mask >> new_assign[edge.dep]) & 1:
                    return None
            else:
                narrowed = new_dom.get(edge.dep, self.base[edge.dep]) & mask
                if not narrowed:
                    return None
                new_dom[edge.dep] = narrowed
        propagated = self._propagate(new_assign, new_dom)
        return None if propagated is None else (new_assign, propagated)

    def _propagate(self, assign: dict[str, int], dom: dict[str, int]) -> dict[str, int] | None:
        """Generalised arc consistency over the unassigned packages.

        A candidate version is dropped when one of its requirements cannot be met by what remains
        of the dependency's domain. When every remaining candidate of a package requires the same
        dependency, that dependency becomes required too (forced presence) and its domain is
        narrowed to the union of what the candidates allow.
        """
        dom = dict(dom)
        changed = True
        while changed:
            changed = False
            for name in [n for n in dom if n not in assign]:
                kept = 0
                allowed: dict[str, int] = {}
                seen: dict[str, int] = {}
                for vi in _bits(dom[name]):
                    needs: dict[str, int] = {}
                    viable = True
                    for edge in self._edges(name, vi):
                        mask = self._edge_mask(edge)
                        if edge.dep in assign:
                            viable = bool((mask >> assign[edge.dep]) & 1)
                        else:
                            current = needs.get(edge.dep, dom.get(edge.dep, self.base[edge.dep]))
                            needs[edge.dep] = current & mask
                            viable = needs[edge.dep] != 0
                        if not viable:
                            break
                    if not viable:
                        continue
                    kept |= 1 << vi
                    for dep, mask in needs.items():
                        allowed[dep] = allowed.get(dep, 0) | mask
                        seen[dep] = seen.get(dep, 0) + 1
                if not kept:
                    return None
                if kept != dom[name]:
                    dom[name] = kept
                    changed = True
                total = kept.bit_count()
                for dep, mask in allowed.items():
                    if seen[dep] != total:
                        continue
                    narrowed = dom.get(dep, self.base[dep]) & mask
                    if not narrowed:
                        return None
                    if dom.get(dep) != narrowed:
                        dom[dep] = narrowed
                        changed = True
        return dom

    def _objective(self, assign: dict[str, int]) -> tuple[int, int, int, int]:
        p = self.p
        advisories: set[str] = set()
        majors = changed = distance = 0
        for name, i in assign.items():
            advisories |= p.adv[name][i]
            majors += p.major[name][i]
            changed += p.change[name][i]
            distance += p.dist[name][i]
        changed += sum(1 for name in p.pin_index if name not in assign)
        return (len(advisories), majors, changed, distance)

    def _leaf(self, assign: dict[str, int]) -> bool:
        key = (self._objective(assign), tuple(assign.get(n, -1) for n in self.p.names))
        if self.best_key is None or key < self.best_key:
            self.best_key, self.best_assign = key, dict(assign)
        return True

    def _floor(self, name: str, mask: int) -> tuple[tuple[int, int, int, int], frozenset[str]]:
        """Lower bound for one package over a domain.

        The vector is the lexicographic minimum of (local advisories, major, change, distance)
        over the candidates; lexicographic order is compatible with addition, so these minima
        can be summed across packages. Advisories that touch several packages are not additive,
        so only those every candidate carries are returned, as a set.
        """
        cache_key = (name, mask)
        hit = self.floor_cache.get(cache_key)
        if hit is not None:
            return hit
        p = self.p
        indices = list(_bits(mask))
        vector = min(
            (p.local[name][i], p.major[name][i], p.change[name][i], p.dist[name][i])
            for i in indices
        )
        forced = frozenset.intersection(*(p.shared[name][i] for i in indices))
        self.floor_cache[cache_key] = (vector, forced)
        return vector, forced

    def _bound(
        self, assign: dict[str, int], dom: dict[str, int], pending: list[str]
    ) -> tuple[int, int, int, int]:
        p = self.p
        shared: set[str] = set()
        total = [0, 0, 0, 0]
        for name, i in assign.items():
            shared |= p.shared[name][i]
            total[0] += p.local[name][i]
            total[1] += p.major[name][i]
            total[2] += p.change[name][i]
            total[3] += p.dist[name][i]
        for name in pending:
            vector, forced = self._floor(name, dom[name])
            shared |= forced
            for k in range(4):
                total[k] += vector[k]
        return (total[0] + len(shared), total[1], total[2], total[3])
