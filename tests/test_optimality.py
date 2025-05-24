"""Optimality against exhaustive search, and irreducibility of every reported core."""

from __future__ import annotations

import pytest

from bumpplan.core import minimal_core
from bumpplan.planner import make_plan
from bumpplan.solver import Problem
from bumpplan.testing import brute_force, constraint_keys, random_instance
from bumpplan.verify import verify_lock

SEEDS = range(200)


@pytest.fixture(scope="module")
def solved():
    out = {}
    for seed in SEEDS:
        inst = random_instance(seed)
        index, direct, pins, advisories = inst.parsed()
        out[seed] = (inst, make_plan(index, direct, pins, advisories, inst.env))
    return out


def test_generator_is_deterministic():
    assert random_instance(7).index == random_instance(7).index
    assert random_instance(7).index != random_instance(8).index


def test_solver_objective_equals_brute_force_on_200_instances(solved):
    for seed, (inst, report) in solved.items():
        reference = brute_force(inst)
        assert reference is not None, seed
        assert tuple(report.objective) == reference[0], seed


def test_solver_plan_is_the_unique_brute_force_optimum(solved):
    for seed, (inst, report) in solved.items():
        assert report.pins == brute_force(inst)[1], seed


def test_every_solver_plan_passes_the_independent_verifier(solved):
    for seed, (inst, report) in solved.items():
        index, direct, _, advisories = inst.parsed()
        result = verify_lock(report.pins, direct, index, advisories, inst.env)
        assert result.ok, (seed, [v.message for v in result.violations])


def test_instances_exercise_changes_removals_and_conflicts(solved):
    reports = [r for _, r in solved.values()]
    assert sum(bool(r.changes) for r in reports) >= 30
    assert any(c.kind == "removed" for r in reports for c in r.changes)
    assert any(o.reason == "conflict" for r in reports for o in r.open)


def test_cores_are_irreducible_in_every_random_instance(solved):
    checked = 0
    for seed, (inst, report) in solved.items():
        everything = frozenset(constraint_keys(inst))
        for advisory_id, core in report.cores.items():
            outside = everything - core.keys()
            assert brute_force(inst, forbid=advisory_id, dropped=outside, optimize=False) is None, (
                seed
            )
            for member in core.keys():
                again = brute_force(
                    inst, forbid=advisory_id, dropped=outside | {member}, optimize=False
                )
                assert again is not None, (seed, member)
            checked += 1
    assert checked >= 30


def test_clearable_advisory_has_no_core(solved):
    for seed, (inst, report) in solved.items():
        index, direct, pins, advisories = inst.parsed()
        problem = Problem(index, direct, pins, advisories, inst.env)
        for item in report.open:
            if item.reason == "trade-off":
                advisory = next(a for a in advisories if a.id == item.advisory)
                assert minimal_core(problem, advisory) is None, seed
