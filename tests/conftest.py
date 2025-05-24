from __future__ import annotations

import re

import pytest

from bumpplan import fixtures
from bumpplan.env import Environment
from bumpplan.index import Index
from bumpplan.inputs import read_direct, read_lock
from bumpplan.osv import load_advisories
from bumpplan.planner import make_plan

ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def clean(text: str) -> str:
    """Strip ANSI codes and collapse whitespace so assertions do not depend on terminal width."""
    return " ".join(ANSI.sub("", text).split())


@pytest.fixture(scope="session")
def index() -> Index:
    return Index.load(fixtures.index_path())


@pytest.fixture(scope="session")
def advisories():
    return load_advisories(fixtures.advisories_dir())


@pytest.fixture(scope="session")
def plan_for(index, advisories):
    cache: dict = {}

    def run(
        service: str, platform: str = "linux", python: str = "3.12", kind: str = "requirements.txt"
    ):
        key = (service, platform, python, kind)
        if key not in cache:
            env = Environment(python, platform)
            lock = read_lock(fixtures.lock_path(service, kind), env)
            direct = read_direct(fixtures.project_path(service))
            cache[key] = make_plan(index, direct, lock, advisories, env)
        return cache[key]

    return run
