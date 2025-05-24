from __future__ import annotations

import time

import pytest

from bumpplan import fixtures
from bumpplan.core import constraint_universe
from bumpplan.env import Environment
from bumpplan.inputs import read_direct, read_lock
from bumpplan.planner import make_plan
from bumpplan.solver import Problem
from bumpplan.verify import verify_lock


def test_index_shape(index):
    assert 30 <= len(index.names()) <= 40
    for name in index.names():
        assert 3 <= len(index.releases(name)) <= 12, name


def test_fourteen_fictional_advisories(advisories):
    assert len(advisories) == 14
    assert all(a.id.startswith("DEMO-2026-") for a in advisories)
    assert sum(a.withdrawn for a in advisories) == 1


@pytest.mark.parametrize("service", fixtures.SERVICES)
def test_original_locks_satisfy_every_requirement(service, index, advisories):
    env = Environment()
    lock = read_lock(fixtures.lock_path(service), env)
    report = verify_lock(lock, read_direct(fixtures.project_path(service)), index, advisories, env)
    assert report.ok and not report.yanked


@pytest.mark.parametrize("service", fixtures.SERVICES)
def test_every_service_plan_passes_verify(service, plan_for, index, advisories):
    report = plan_for(service)
    direct = read_direct(fixtures.project_path(service))
    assert verify_lock(report.pins, direct, index, advisories, Environment()).ok


def test_docs_render_plan(plan_for):
    report = plan_for("docs-render")
    assert {c.package: (str(c.new), c.kind) for c in report.changes} == {
        "imgtool": ("5.1.0", "minor"),  # explicit versions list
        "mdparse": ("2.3.4", "patch"),
        "svgrender": ("2.1.1", "minor"),  # two ranges, one ending in last_affected
        "tmplengine": ("3.1.4", "patch"),
    }
    assert [o.advisory for o in report.open] == ["DEMO-2026-0006"]


def test_fraud_score_plan_allows_the_major_bump_and_explains_the_trade_off(plan_for):
    report = plan_for("fraud-score")
    kinds = {c.package: c.kind for c in report.changes}
    assert kinds["yamlish"] == "major" and report.objective.major_bumps == 1
    assert (
        kinds["numkit"] == "minor"
        and kinds["tablekit"] == "minor"
        and kinds["treeboost"] == "minor"
    )
    item = next(o for o in report.open if o.advisory == "DEMO-2026-0013")
    assert item.reason == "trade-off" and item.reopens == ("DEMO-2026-0014",)


def test_fraud_score_is_the_largest_closure_and_plans_quickly(index, advisories):
    env = Environment()
    direct = read_direct(fixtures.project_path("fraud-score"))
    lock = read_lock(fixtures.lock_path("fraud-score"), env)
    assert len(lock) >= 24
    start = time.perf_counter()
    make_plan(index, direct, lock, advisories, env)
    assert time.perf_counter() - start < 5.0


def test_open_cores_in_fixtures_are_irreducible(plan_for, index, advisories):
    env = Environment()
    checked = 0
    for service in fixtures.SERVICES:
        report = plan_for(service)
        problem = Problem(
            index,
            read_direct(fixtures.project_path(service)),
            read_lock(fixtures.lock_path(service), env),
            advisories,
            env,
        )
        universe = {c.key for c in constraint_universe(problem)}
        for advisory_id, core in report.cores.items():
            outside = frozenset(universe - core.keys())
            assert problem.solve(optimize=False, forbid=advisory_id, dropped=outside) is None
            for member in core.keys():
                dropped = outside | {member}
                assert (
                    problem.solve(optimize=False, forbid=advisory_id, dropped=dropped) is not None
                )
            checked += 1
    assert checked >= 1
