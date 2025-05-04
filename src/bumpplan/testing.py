"""Seeded random instances and an exhaustive reference solver.

``random_instance`` builds a tiny package world (up to 5 packages with up to 4 versions each) with
random requirements, yanked releases and advisories, plus a consistent lock to start from.
``brute_force`` enumerates every assignment and returns the best one under the same objective the
solver optimises. It shares no search code with :mod:`bumpplan.solver`, so agreement between the two
is evidence, not tautology.
"""

from __future__ import annotations

import itertools
import random
from dataclasses import dataclass, field

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name
from packaging.version import Version

from bumpplan.env import Environment
from bumpplan.index import Index
from bumpplan.osv import Advisory, parse_advisory

POOL = ["1.0.0", "1.1.0", "1.2.0", "2.0.0", "2.1.0", "3.0.0"]
MARKERS = ['sys_platform == "win32"', 'python_version >= "3.8"', 'python_version < "3.9"']


@dataclass
class Instance:
    index: dict
    direct: list[str]
    lock: dict[str, str]
    advisories: list[dict]
    env: Environment = field(default_factory=Environment)

    def parsed(self) -> tuple[Index, list[Requirement], dict[str, Version], list[Advisory]]:
        return (
            Index.from_json(self.index),
            [Requirement(d) for d in self.direct],
            {n: Version(v) for n, v in self.lock.items()},
            [parse_advisory(a) for a in self.advisories],
        )


def _spec(rng: random.Random, versions: list[str]) -> str:
    a, b = sorted(rng.sample(POOL, 2))
    return rng.choice(
        [
            "",
            f">={rng.choice(versions)}",
            f"<{rng.choice(POOL[1:])}",
            f"=={rng.choice(versions)}",
            f">={a},<{b}",
            f"!={rng.choice(versions)}",
            f">={rng.choice(POOL)}",
        ]
    )


def _draw(rng: random.Random) -> Instance:
    count = rng.randint(2, 5)
    names = [f"p{i}" for i in range(count)]
    versions = {n: sorted(rng.sample(POOL, rng.randint(1, 4))) for n in names}
    index: dict = {}
    for n in names:
        index[n] = {}
        for v in versions[n]:
            requires = []
            for other in names:
                if other != n and rng.random() < 0.3:
                    marker = f"; {rng.choice(MARKERS)}" if rng.random() < 0.15 else ""
                    requires.append(f"{other}{_spec(rng, versions[other])}{marker}")
            index[n][v] = {"requires_dist": requires, "yanked": rng.random() < 0.15}
    direct = [
        f"{n}{_spec(rng, versions[n])}" for n in rng.sample(names, rng.randint(1, min(3, count)))
    ]
    return Instance(index, direct, {}, [])


def _advisories(rng: random.Random, inst: Instance) -> list[dict]:
    """Random advisories, most of them aimed at versions the lock currently uses."""
    names = sorted(inst.index)
    found = []
    for k in range(rng.randint(1, 4)):
        locked = sorted(inst.lock)
        n = rng.choice(locked) if locked and rng.random() < 0.75 else rng.choice(names)
        have = sorted(inst.index[n], key=Version)
        target = inst.lock.get(n, rng.choice(have))
        above = [v for v in POOL if Version(v) > Version(target)] or [target]
        below = [v for v in POOL if Version(v) <= Version(target)]
        shape = rng.choices(["from0", "span", "last", "list", "open"], [4, 3, 1, 2, 1])[0]
        affected: dict = {"package": {"ecosystem": "PyPI", "name": n}}
        if shape == "from0":
            events = [{"introduced": "0"}, {"fixed": rng.choice(above)}]
        elif shape == "span":
            events = [{"introduced": rng.choice(below)}, {"fixed": rng.choice(above)}]
        elif shape == "last":
            events = [{"introduced": rng.choice(below)}, {"last_affected": target}]
        elif shape == "open":
            events = [{"introduced": rng.choice(below)}]
        else:
            events = []
            affected["versions"] = sorted({target, rng.choice(POOL)})
        if events:
            affected["ranges"] = [{"type": "ECOSYSTEM", "events": events}]
        record = {"id": f"RND-{k}", "affected": [affected]}
        if rng.random() < 0.08:
            record["withdrawn"] = "2026-01-01T00:00:00Z"
        found.append(record)
    return found


def random_instance(seed: int) -> Instance:
    """A deterministic random instance with a lock that satisfies every requirement."""
    rng = random.Random(seed)
    while True:
        inst = _draw(rng)
        idx, direct, _, _ = inst.parsed()
        valid = [a for a in _assignments(idx, direct, inst.env, {}, frozenset(), None, False)]
        if valid:
            inst.lock = {n: str(idx.releases(n)[i].version) for n, i in rng.choice(valid).items()}
            inst.advisories = _advisories(rng, inst)
            return inst


def constraint_keys(inst: Instance) -> list[tuple]:
    """Every direct and dependency constraint, in the key format used by the solver."""
    idx, direct, _, _ = inst.parsed()
    keys: list[tuple] = [("direct", s) for s, r in enumerate(direct) if inst.env.holds(r.marker)]
    for name in idx.names():
        for vi, release in enumerate(idx.releases(name)):
            keys += [
                ("edge", name, vi, s)
                for s, r in enumerate(release.requires)
                if inst.env.holds(r.marker)
            ]
    return keys + implicit_keys(inst)


def implicit_keys(inst: Instance) -> list[tuple]:
    """The yanked and below-the-lock versions, derived from the instance without the solver."""
    idx, _, pins, _ = inst.parsed()
    found = []
    for name in idx.names():
        pin = pins.get(name)
        for vi, release in enumerate(idx.releases(name)):
            if release.yanked and release.version != pin:
                found.append(("yanked", name, vi))
            elif pin is not None and release.version < pin:
                found.append(("downgrade", name, vi))
    return found


def _assignments(idx, direct, env, pins, dropped, forbid, enforce_pins, advisories=()):
    """Yield every valid assignment {package: version index}."""
    names = idx.names()
    choices = [[None, *range(len(idx.releases(n)))] for n in names]
    live_direct = [
        (s, r) for s, r in enumerate(direct) if env.holds(r.marker) and ("direct", s) not in dropped
    ]
    for combo in itertools.product(*choices):
        plan = {n: i for n, i in zip(names, combo, strict=True) if i is not None}
        if _valid(idx, live_direct, env, plan, pins, dropped, forbid, enforce_pins, advisories):
            yield plan


def _valid(idx, live_direct, env, plan, pins, dropped, forbid, enforce_pins, advisories):
    for name, i in plan.items():
        release = idx.releases(name)[i]
        if enforce_pins:
            pin = pins.get(name)
            if release.yanked and release.version != pin and ("yanked", name, i) not in dropped:
                return False
            if pin is not None and release.version < pin and ("downgrade", name, i) not in dropped:
                return False
        if forbid is not None and any(
            a.id == forbid and a.affects(name, release.version) for a in advisories
        ):
            return False
    reached: set[str] = set()
    todo = []
    for _, req in live_direct:
        name = canonicalize_name(req.name)
        if name not in plan or not req.specifier.contains(
            idx.releases(name)[plan[name]].version, prereleases=True
        ):
            return False
        todo.append(name)
    while todo:
        name = todo.pop()
        if name in reached:
            continue
        reached.add(name)
        for slot, req in enumerate(idx.releases(name)[plan[name]].requires):
            if not env.holds(req.marker) or ("edge", name, plan[name], slot) in dropped:
                continue
            dep = canonicalize_name(req.name)
            if dep not in plan or not req.specifier.contains(
                idx.releases(dep)[plan[dep]].version, prereleases=True
            ):
                return False
            todo.append(dep)
    return reached == set(plan)


def objective(idx, plan, pins, advisories) -> tuple[int, int, int, int]:
    """(advisories affecting the plan, major changes, packages changed, version distance)."""
    hits = {
        a.id
        for a in advisories
        for n, i in plan.items()
        if a.affects(n, idx.releases(n)[i].version)
    }
    majors = changed = distance = 0
    for name, i in plan.items():
        versions = [r.version for r in idx.releases(name)]
        pin = pins.get(name)
        if pin is None:
            live = [k for k, r in enumerate(idx.releases(name)) if not r.yanked]
            ref = live[-1] if live else len(versions) - 1
            changed += 1
        else:
            ref = versions.index(pin)
            majors += int(versions[i].major != pin.major)
            changed += int(i != ref)
        distance += abs(i - ref)
    changed += sum(1 for name in pins if name not in plan)
    return (len(hits), majors, changed, distance)


def brute_force(
    inst: Instance,
    *,
    forbid: str | None = None,
    dropped: frozenset[tuple] = frozenset(),
    optimize: bool = True,
):
    """Best valid assignment as (objective, {package: Version}), or ``None`` if none is valid."""
    idx, direct, pins, advisories = inst.parsed()
    names = idx.names()
    best = None
    for plan in _assignments(idx, direct, inst.env, pins, dropped, forbid, True, advisories):
        key = (
            objective(idx, plan, pins, advisories),
            tuple(plan.get(n, -1) for n in names),
        )
        if best is None or key < best[0]:
            best = (key, plan)
            if not optimize:
                break
    if best is None:
        return None
    (obj, _), plan = best
    return obj, {n: idx.releases(n)[i].version for n, i in plan.items()}
