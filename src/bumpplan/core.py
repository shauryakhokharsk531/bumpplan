"""Minimal unsatisfiable cores, by deletion.

To explain why an advisory stays open, start from every constraint plus the query "this advisory
does not affect the plan". The set is unsatisfiable. Constraints include the solver's implicit
rules (a yanked release may not be chosen, a locked package may not be downgraded), so a core can
name "foo 2.0.0 is yanked" as the true blocker. Drop constraints one at a time and keep each
drop that leaves the set unsatisfiable. What remains is irreducible: remove any one member and a
valid plan exists in which the advisory no longer affects anything.
"""

from __future__ import annotations

from dataclasses import dataclass

from bumpplan.osv import Advisory
from bumpplan.solver import Direct, Edge, Implicit, Problem


@dataclass(frozen=True)
class Core:
    """An irreducible set of constraints plus the advisory they block."""

    advisory: str
    constraints: tuple[Direct | Edge | Implicit, ...]
    chain: tuple[str, ...]

    def size(self) -> int:
        """Number of members, counting the advisory itself."""
        return len(self.constraints) + 1

    def keys(self) -> frozenset[tuple]:
        return frozenset(c.key for c in self.constraints)


def describe_constraint(problem: Problem, constraint: Direct | Edge | Implicit) -> str:
    if isinstance(constraint, Implicit):
        return constraint.text
    if isinstance(constraint, Direct):
        return f"direct: {constraint.text}"
    version = problem.versions[constraint.owner][constraint.version]
    return f"{constraint.owner} {version} requires {constraint.text}"


def describe_advisory(advisory: Advisory) -> str:
    entries = sorted(advisory.affected, key=lambda a: a.name)
    if len(entries) == 1:
        return f"{advisory.id}: affected {entries[0].describe()}"
    return f"{advisory.id}: affected " + "; ".join(f"{e.name} {e.describe()}" for e in entries)


def constraint_universe(problem: Problem) -> list[Direct | Edge | Implicit]:
    """Every constraint that can matter: direct requirements, edges of reachable packages, and
    the solver's own yank and downgrade rules for those packages."""
    graph = problem.package_sets()
    reachable: set[str] = set()
    todo = [d.name for d in problem.direct]
    while todo:
        name = todo.pop()
        if name in reachable or name not in graph:
            continue
        reachable.add(name)
        todo.extend(graph[name])
    edges = [
        e for name in sorted(reachable) for per_version in problem.edges[name] for e in per_version
    ]
    implicit = [c for c in problem.implicit_constraints() if c.name in reachable]
    return [*problem.direct, *edges, *implicit]


def minimal_core(problem: Problem, advisory: Advisory) -> Core | None:
    """The irreducible core blocking ``advisory``, or ``None`` if it can be cleared on its own."""
    if problem.solve(optimize=False, forbid=advisory.id) is not None:
        return None
    removed: set[tuple] = set()
    universe = constraint_universe(problem)
    for constraint in universe:
        trial = frozenset(removed | {constraint.key})
        if problem.solve(optimize=False, forbid=advisory.id, dropped=trial) is None:
            removed.add(constraint.key)
    kept = tuple(c for c in universe if c.key not in removed)
    chain = (*(describe_constraint(problem, c) for c in kept), describe_advisory(advisory))
    return Core(advisory.id, kept, chain)
