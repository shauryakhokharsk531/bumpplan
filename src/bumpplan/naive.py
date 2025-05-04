"""The one-advisory-at-a-time upgrade most scanners suggest, kept to show why it breaks."""

from __future__ import annotations

from collections.abc import Iterable

from packaging.version import Version

from bumpplan.env import Environment
from bumpplan.index import Index
from bumpplan.osv import Advisory


def naive_lock(
    lock: dict[str, Version],
    index: Index,
    advisories: Iterable[Advisory],
    env: Environment,
) -> dict[str, Version]:
    """Bump each affected package alone to its first fixed release, then repair unmet needs.

    The repair is what ``pip install -U <package>`` would do: a dependency that no longer satisfies
    a bumped package's requirement is raised to the lowest non-yanked version that does. Nothing
    re-checks the packages that depend on the raised dependency, which is how conflicts slip in.
    """
    advisories = list(advisories)
    result = dict(lock)
    bumped: list[str] = []
    for name in sorted(lock):
        hits = [a for a in advisories if a.affects(name, lock[name])]
        if not hits:
            continue
        for release in index.releases(name):
            if (
                release.version > lock[name]
                and not release.yanked
                and not any(a.affects(name, release.version) for a in hits)
            ):
                result[name] = release.version
                bumped.append(name)
                break
    for name in bumped:
        release = next(r for r in index.releases(name) if r.version == result[name])
        for req in release.requires:
            if not env.holds(req.marker):
                continue
            dep = req.name.lower().replace("_", "-")
            current = result.get(dep)
            if current is not None and req.specifier.contains(current, prereleases=True):
                continue
            for candidate in index.releases(dep):
                if not candidate.yanked and req.specifier.contains(
                    candidate.version, prereleases=True
                ):
                    result[dep] = candidate.version
                    break
    return result
