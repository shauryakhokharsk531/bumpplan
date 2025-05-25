"""Solver behaviour on small hand-built worlds."""

from __future__ import annotations

import pytest
from packaging.requirements import Requirement
from packaging.version import Version

from bumpplan.core import minimal_core
from bumpplan.env import Environment
from bumpplan.index import Index
from bumpplan.osv import parse_advisory
from bumpplan.planner import bump_kind, make_plan
from bumpplan.solver import PlanError, Problem

ENV = Environment()


def world(packages: dict) -> Index:
    return Index.from_json(
        {
            name: {v: {"requires_dist": r, "yanked": y} for v, (r, y) in versions.items()}
            for name, versions in packages.items()
        }
    )


def advisory(adv_id: str, name: str, fixed: str):
    return parse_advisory(
        {
            "id": adv_id,
            "affected": [
                {
                    "package": {"ecosystem": "PyPI", "name": name},
                    "ranges": [
                        {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]}
                    ],
                }
            ],
        }
    )


def plan(index, direct, lock, advisories, **kw):
    return make_plan(
        index,
        [Requirement(d) for d in direct],
        {n: Version(v) for n, v in lock.items()},
        advisories,
        ENV,
        **kw,
    )


def test_single_patch_bump_changes_only_the_affected_package():
    idx = world(
        {
            "a": {"1.0": ([], False), "1.1": ([], False), "1.2": ([], False)},
            "b": {"1.0": ([], False), "2.0": ([], False)},
        }
    )
    report = plan(idx, ["a", "b"], {"a": "1.0", "b": "1.0"}, [advisory("X-1", "a", "1.1")])
    assert [(c.package, str(c.new)) for c in report.changes] == [("a", "1.1")]
    assert report.cleared == ["X-1"] and not report.open


def test_nearest_fixed_version_is_chosen_over_the_newest():
    idx = world({"a": {f"1.{i}": ([], False) for i in range(5)}})
    report = plan(idx, ["a"], {"a": "1.0"}, [advisory("X-1", "a", "1.2")])
    assert report.pins["a"] == Version("1.2")


def test_yanked_fix_is_skipped():
    idx = world({"a": {"1.0": ([], False), "1.1": ([], True), "1.2": ([], False)}})
    assert plan(idx, ["a"], {"a": "1.0"}, [advisory("X-1", "a", "1.1")]).pins["a"] == Version("1.2")


def test_pinned_yanked_version_may_stay():
    idx = world({"a": {"1.0": ([], True), "1.1": ([], False)}})
    report = plan(idx, ["a"], {"a": "1.0"}, [])
    assert report.pins["a"] == Version("1.0") and not report.changes


def test_downgrade_is_refused_unless_allowed():
    idx = world({"a": {"1.0": ([], False), "2.0": ([], False)}, "b": {"1.0": ([], False)}})
    direct, lock = ["a<2"], {"a": "1.0"}
    assert plan(idx, direct, lock, []).pins["a"] == Version("1.0")
    locked_high = {"a": "2.0"}
    with pytest.raises(PlanError):
        plan(idx, ["a<2"], locked_high, [])
    allowed = plan(idx, ["a<2"], locked_high, [], allow_downgrade=True)
    assert allowed.pins["a"] == Version("1.0")
    assert allowed.changes[0].kind == "downgrade"


def test_package_no_longer_required_is_removed():
    idx = world({"a": {"1.0": (["b"], False), "1.1": ([], False)}, "b": {"1.0": ([], False)}})
    report = plan(idx, ["a"], {"a": "1.0", "b": "1.0"}, [advisory("X-1", "a", "1.1")])
    assert {c.package: c.kind for c in report.changes} == {"a": "minor", "b": "removed"}
    assert "b" not in report.pins


def test_new_dependency_is_added():
    idx = world(
        {
            "a": {"1.0": ([], False), "1.1": (["c>=1"], False)},
            "c": {"1.0": ([], False), "1.5": ([], False)},
        }
    )
    report = plan(idx, ["a"], {"a": "1.0"}, [advisory("X-1", "a", "1.1")])
    assert {c.package: (c.kind, str(c.new)) for c in report.changes}["c"] == ("added", "1.5")


def test_fewer_major_bumps_beat_fewer_changes():
    idx = world(
        {
            "a": {
                "1.0": (["j<2.4"], False),
                "1.9": (["j<3", "k>=3.2"], False),
                "2.0": (["j>=2.4"], False),
            },
            "j": {"2.3": ([], False), "2.4": ([], False)},
            "k": {"3.0": ([], False), "3.2": ([], False)},
        }
    )
    report = plan(idx, ["a"], {"a": "1.0", "j": "2.3", "k": "3.0"}, [advisory("X-1", "j", "2.4")])
    assert report.pins == {"a": Version("1.9"), "j": Version("2.4"), "k": Version("3.2")}
    assert report.objective.major_bumps == 0 and report.objective.packages_changed == 3


def test_fewer_advisories_beat_fewer_major_bumps():
    idx = world({"a": {"1.0": ([], False), "2.0": ([], False)}})
    report = plan(idx, ["a"], {"a": "1.0"}, [advisory("X-1", "a", "2.0")])
    assert report.pins["a"] == Version("2.0") and report.objective.major_bumps == 1


def test_incompatible_fixes_leave_one_advisory_open_as_a_trade_off():
    idx = world(
        {
            "a": {"1.0": ([], False), "2.0": (["b<2"], False)},
            "b": {"1.0": ([], False), "2.0": ([], False)},
        }
    )
    advisories = [advisory("X-1", "a", "2.0"), advisory("X-2", "b", "2.0")]
    report = plan(idx, ["a", "b"], {"a": "1.0", "b": "1.0"}, advisories)
    assert report.objective.advisories == 1
    (item,) = report.open
    # equal on every objective component; the tie goes to the lower version of the first package
    assert (item.advisory, item.reason, item.reopens) == ("X-1", "trade-off", ("X-2",))
    assert report.pins == {"a": Version("1.0"), "b": Version("2.0")}


def test_core_names_every_constraint_that_blocks_the_fix():
    idx = world(
        {
            "a": {"1.0": (["b<2"], False), "1.1": (["b<2"], False)},
            "b": {"1.0": ([], False), "2.0": ([], False)},
        }
    )
    report = plan(idx, ["a"], {"a": "1.0", "b": "1.0"}, [advisory("X-1", "b", "2.0")])
    (item,) = report.open
    assert item.reason == "conflict"
    assert set(item.core) == {
        "direct: a",
        "a 1.0 requires b<2",
        "a 1.1 requires b<2",
        "X-1: affected <2.0",
    }
    assert item.core[-1] == "X-1: affected <2.0"


def test_lock_missing_from_index_is_an_error():
    idx = world({"a": {"1.0": ([], False)}})
    with pytest.raises(PlanError, match="not in the index"):
        plan(idx, ["a"], {"a": "9.9"}, [])


def test_unsatisfiable_direct_requirement_is_an_error():
    idx = world({"a": {"1.0": ([], False)}})
    with pytest.raises(PlanError, match="no assignment"):
        plan(idx, ["a>=2"], {"a": "1.0"}, [])


def test_solve_without_optimising_returns_any_valid_plan():
    idx = world({"a": {"1.0": (["b>=2"], False)}, "b": {"1.0": ([], False), "2.0": ([], False)}})
    problem = Problem(idx, [Requirement("a")], {"a": Version("1.0"), "b": Version("1.0")}, [], ENV)
    assert problem.solve(optimize=False).versions == {"a": Version("1.0"), "b": Version("2.0")}
    relaxed = problem.solve(dropped=frozenset({("edge", "a", 0, 0)}))
    assert relaxed.versions == {"a": Version("1.0")}  # b is no longer required, so it is removed


def test_bump_kind_labels():
    v = Version
    assert bump_kind(v("1.0.0"), v("1.0.1")) == "patch"
    assert bump_kind(v("1.0.0"), v("1.1.0")) == "minor"
    assert bump_kind(v("1.9.0"), v("2.0.0")) == "major"
    assert bump_kind(None, v("1.0")) == "added" and bump_kind(v("1.0"), None) == "removed"
    assert bump_kind(v("2.0"), v("1.0")) == "downgrade"


def test_core_names_the_yanked_release_that_blocks_the_fix():
    idx = world(
        {
            "a": {"1.0": ([], False), "2.0": ([], False)},
            "b": {"1.0": (["a<2"], False), "1.1": (["a<2"], False), "2.0": (["a>=2"], True)},
        }
    )
    problem = Problem(
        idx,
        [Requirement("b")],
        {"a": Version("1.0"), "b": Version("1.0")},
        [advisory("X-1", "a", "2.0")],
        ENV,
    )
    core = minimal_core(problem, advisory("X-1", "a", "2.0"))
    assert core is not None
    assert "b 2.0 is yanked" in core.chain
    assert all("direct" not in line or "b" in line for line in core.chain)


def test_core_names_the_downgrade_rule_when_the_only_fix_is_lower():
    idx = world(
        {
            "a": {"1.0": ([], False), "2.0": ([], False), "3.0": ([], False)},
            "c": {"1.0": (["a<2"], False), "2.0": (["a>=3"], False)},
        }
    )
    lock = {"a": Version("3.0"), "c": Version("2.0")}
    adv = parse_advisory(
        {
            "id": "X-2",
            "affected": [
                {
                    "package": {"ecosystem": "PyPI", "name": "a"},
                    "ranges": [
                        {"type": "ECOSYSTEM", "events": [{"introduced": "2.5"}, {"fixed": "3.5"}]}
                    ],
                }
            ],
        }
    )
    problem = Problem(idx, [Requirement("c")], lock, [adv], ENV)
    core = minimal_core(problem, adv)
    assert core is not None
    assert "c 1.0 is below the locked 2.0" in core.chain


def test_yanked_only_fix_is_reported_as_no_fix_published():
    idx = world({"foo": {"1.0": ([], False), "1.5": ([], False), "2.0": ([], True)}})
    report = plan(idx, ["foo"], {"foo": "1.5"}, [advisory("X-1", "foo", "2.0")])
    (item,) = report.open
    assert item.reason == "no-fix-published" and not item.core


def test_fix_reachable_only_by_downgrade_is_no_fix_published_unless_allowed():
    idx = world({"foo": {"1.0": ([], False), "2.0": ([], False), "2.7": ([], False)}})
    adv = parse_advisory(
        {
            "id": "X-3",
            "affected": [
                {
                    "package": {"ecosystem": "PyPI", "name": "foo"},
                    "ranges": [
                        {
                            "type": "ECOSYSTEM",
                            "events": [
                                {"introduced": "1.5"},
                                {"fixed": "2.0"},
                                {"introduced": "2.5"},
                            ],
                        }
                    ],
                }
            ],
        }
    )
    report = plan(idx, ["foo"], {"foo": "2.7"}, [adv])
    (item,) = report.open
    assert item.reason == "no-fix-published" and not item.core
    report = plan(idx, ["foo"], {"foo": "2.7"}, [adv], allow_downgrade=True)
    assert not report.open


def _blocked_problem(idx, direct, lock, adv, **kw):
    return Problem(
        idx,
        [Requirement(d) for d in direct],
        {n: Version(v) for n, v in lock.items()},
        [adv],
        ENV,
        **kw,
    )


def test_forbid_is_unsatisfiable_until_the_yank_rule_is_dropped():
    idx = world(
        {
            "a": {"1.0": ([], False), "2.0": ([], True)},
        }
    )
    adv = advisory("X-1", "a", "2.0")
    problem = _blocked_problem(idx, ["a"], {"a": "1.0"}, adv)
    assert problem.solve(optimize=False, forbid="X-1") is None
    freed = problem.solve(optimize=False, forbid="X-1", dropped=frozenset({("yanked", "a", 1)}))
    assert freed is not None and freed.versions == {"a": Version("2.0")}


def test_forbid_is_unsatisfiable_until_the_downgrade_rule_is_dropped():
    idx = world({"a": {"1.0": ([], False), "2.0": ([], False), "3.0": ([], False)}})
    adv = parse_advisory(
        {
            "id": "X-2",
            "affected": [
                {
                    "package": {"ecosystem": "PyPI", "name": "a"},
                    "ranges": [
                        {"type": "ECOSYSTEM", "events": [{"introduced": "2.5"}, {"fixed": "3.5"}]}
                    ],
                }
            ],
        }
    )
    problem = _blocked_problem(idx, ["a"], {"a": "3.0"}, adv)
    assert problem.solve(optimize=False, forbid="X-2") is None
    freed = problem.solve(optimize=False, forbid="X-2", dropped=frozenset({("downgrade", "a", 0)}))
    assert freed is not None and freed.versions["a"] < Version("2.5")
