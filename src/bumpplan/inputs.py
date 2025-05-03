"""Readers for the planner's inputs: lockfiles and the project's direct requirements."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

from packaging.markers import Marker
from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name
from packaging.version import Version

from bumpplan.env import Environment

_HASH = re.compile(r"\s--hash=\S+")
_REFUSED = {"-r", "--requirement", "-c", "--constraint", "-e", "--editable"}


def read_requirements_txt(text: str, env: Environment) -> dict[str, Version]:
    """Parse pinned ``name==version`` lines. Hashes, comments and index options are ignored.

    Options that change which packages are locked (``-r``, ``-c``, ``-e`` and their long forms)
    are refused, because ignoring them would read the lock as smaller than it is.

    Lines whose environment marker is false for ``env`` are skipped, as pip would skip them.
    """
    pins: dict[str, Version] = {}
    for number, raw in enumerate(text.splitlines(), start=1):
        line = _HASH.sub("", raw.split(" #")[0]).rstrip("\\").strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("-"):
            if line.split()[0].split("=")[0] in _REFUSED:
                raise ValueError(
                    f"line {number}: {line!r} pulls in other packages; "
                    "flatten the lock into one file of name==version pins"
                )
            continue
        try:
            req = Requirement(line)
        except InvalidRequirement as exc:
            raise ValueError(f"line {number}: cannot parse {line!r}") from exc
        specs = list(req.specifier)
        if len(specs) != 1 or specs[0].operator != "==":
            raise ValueError(f"line {number}: {line!r} is not an exact pin (name==version)")
        if env.holds(req.marker):
            pins[canonicalize_name(req.name)] = Version(specs[0].version)
    return pins


def read_pylock(text: str, env: Environment) -> dict[str, Version]:
    """Parse the ``[[packages]]`` tables (name, version, optional marker) of a PEP 751 file."""
    data = tomllib.loads(text)
    pins: dict[str, Version] = {}
    for package in data.get("packages", []):
        if "version" not in package:
            continue
        marker = Marker(package["marker"]) if package.get("marker") else None
        if env.holds(marker):
            pins[canonicalize_name(package["name"])] = Version(package["version"])
    return pins


def read_lock(path: Path, env: Environment) -> dict[str, Version]:
    """Read a lockfile; ``pylock*.toml`` is PEP 751, anything else is a pinned requirements file."""
    path = Path(path)
    text = path.read_text()
    if path.suffix == ".toml":
        return read_pylock(text, env)
    return read_requirements_txt(text, env)


def read_direct(path: Path) -> list[Requirement]:
    """The project's direct requirements: ``[project].dependencies`` of a pyproject.toml."""
    data = tomllib.loads(Path(path).read_text())
    return [Requirement(line) for line in data.get("project", {}).get("dependencies", [])]


def write_requirements(pins: dict[str, Version]) -> str:
    """Render pins as a requirements file, sorted by name."""
    lines = [f"{name}=={pins[name]}" for name in sorted(pins)]
    return "\n".join(lines) + "\n"
