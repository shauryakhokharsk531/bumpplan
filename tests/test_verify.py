from __future__ import annotations

from packaging.requirements import Requirement
from packaging.version import Version

from bumpplan.env import Environment
from bumpplan.index import Index
from bumpplan.osv import parse_advisory
from bumpplan.verify import verify_lock

INDEX = Index.from_json(
    {
        "a": {
            "1.0": {"requires_dist": ["b>=2", 'w; sys_platform == "win32"'], "yanked": False},
            "1.1": {"requires_dist": [], "yanked": True},
        },
        "b": {
            "1.0": {"requires_dist": [], "yanked": False},
            "2.0": {"requires_dist": [], "yanked": False},
        },
        "w": {"1.0": {"requires_dist": [], "yanked": False}},
    }
)
ADV = [
    parse_advisory(
        {
            "id": "V-1",
            "affected": [{"package": {"ecosystem": "PyPI", "name": "b"}, "versions": ["1.0"]}],
        }
    )
]


LINUX = Environment()


def check(lock, direct=("a",), env=LINUX):
    return verify_lock(
        {n: Version(v) for n, v in lock.items()}, [Requirement(d) for d in direct], INDEX, ADV, env
    )


def test_consistent_lock_has_no_violations():
    assert check({"a": "1.0", "b": "2.0"}).ok


def test_unmet_dependency_version_is_reported_with_both_sides():
    report = check({"a": "1.0", "b": "1.0"})
    assert [v.message for v in report.violations] == ["a 1.0 requires b>=2, but b 1.0 is locked"]


def test_missing_dependency_and_missing_direct_are_reported():
    report = check({"a": "1.0"}, direct=("a", "c"))
    messages = sorted(v.message for v in report.violations)
    assert messages == [
        "a 1.0 requires b>=2, but b is not locked",
        "direct requires c, but c is not locked",
    ]


def test_every_violation_is_listed_not_just_the_first():
    report = check({"a": "1.0", "b": "1.0"}, direct=("a>=2", "b>=3"))
    assert len(report.violations) == 3


def test_markers_are_evaluated_for_the_target_environment():
    lock = {"a": "1.0", "b": "2.0"}
    assert check(lock).ok
    win = check(lock, env=Environment("3.12", "win32"))
    assert [v.message for v in win.violations] == [
        'a 1.0 requires w; sys_platform == "win32", but w is not locked'
    ]


def test_advisories_and_yanked_versions_are_listed_separately_from_violations():
    report = check({"a": "1.1", "b": "1.0"})
    assert report.ok
    assert [(h.advisory, h.package) for h in report.advisories] == [("V-1", "b")]
    assert report.yanked == [("a", Version("1.1"))]


def test_package_outside_the_index_is_a_violation():
    report = check({"a": "1.0", "b": "2.0", "zzz": "1.0"})
    assert [v.message for v in report.violations] == ["zzz 1.0 is not in the index"]
