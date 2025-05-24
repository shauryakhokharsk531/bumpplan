"""The claims-api fixture: every planted situation, checked against a hand-derived plan."""

from __future__ import annotations

from packaging.version import Version

from bumpplan import fixtures
from bumpplan.env import Environment
from bumpplan.inputs import read_direct, read_lock
from bumpplan.naive import naive_lock
from bumpplan.verify import verify_lock

EXPECTED = {
    "authlite": ("1.6.0", "1.9.0", "minor"),
    "cloudcore": ("1.8.0", "1.9.0", "minor"),
    "cryptobox": ("3.0.1", "3.2.0", "minor"),
    "httpkit": ("3.0.1", "3.0.3", "patch"),
    "jwtcore": ("2.3.1", "2.4.0", "minor"),
    "pdfgen": ("4.0.0", "4.1.0", "minor"),
    "tmplengine": ("3.1.2", "3.1.4", "patch"),
    "urlpool": ("2.0.1", "2.2.1", "minor"),
}


def changes(report):
    return {c.package: (str(c.old), str(c.new), c.kind) for c in report.changes}


def test_plan_equals_hand_derived_plan(plan_for):
    report = plan_for("claims-api")
    assert changes(report) == EXPECTED
    assert tuple(report.objective) == (2, 0, 8, 16)


def test_four_advisories_cleared_and_withdrawn_one_ignored(plan_for):
    report = plan_for("claims-api")
    assert report.cleared == [
        "DEMO-2026-0001",
        "DEMO-2026-0002",
        "DEMO-2026-0003",
        "DEMO-2026-0005",
    ]
    listed = {o.advisory for o in report.open} | set(report.cleared)
    assert "DEMO-2026-0008" not in listed


def test_yamlish_is_open_with_a_two_member_core(plan_for):
    report = plan_for("claims-api")
    item = next(o for o in report.open if o.advisory == "DEMO-2026-0007")
    assert item.reason == "conflict"
    assert item.core == ("direct: yamlish<6", "DEMO-2026-0007: affected <6.0.1")
    assert report.cores["DEMO-2026-0007"].size() == 2


def test_advisory_without_a_fix_is_reported_as_such(plan_for):
    report = plan_for("claims-api")
    item = next(o for o in report.open if o.advisory == "DEMO-2026-0006")
    assert item.reason == "no-fix-published" and item.core == ()
    assert [o.advisory for o in report.open] == ["DEMO-2026-0006", "DEMO-2026-0007"]


def test_decoy_pdfgen_takes_the_middle_version(plan_for):
    report = plan_for("claims-api")
    assert report.pins["pdfgen"] == Version("4.1.0")  # 4.3.0 is newest but inside DEMO-2026-0004


def test_all_minor_path_beats_the_major_bump(plan_for):
    report = plan_for("claims-api")
    assert report.pins["authlite"] == Version("1.9.0") and report.objective.major_bumps == 0
    assert report.pins["jwtcore"] == Version("2.4.0") and report.pins["cryptobox"] == Version(
        "3.2.0"
    )


def test_yanked_release_is_never_chosen(plan_for):
    assert plan_for("claims-api").pins["urlpool"] == Version("2.2.1")


def test_coupled_bump_moves_cloudcore(plan_for):
    report = plan_for("claims-api")
    assert report.pins["cloudcore"] == Version("1.9.0")  # 1.8 pins urlpool<2.1


def test_linux_plan_is_not_constrained_by_the_win32_requirement(plan_for):
    assert "winpipe" not in plan_for("claims-api", platform="linux").pins


def test_win32_plan_gains_the_constraint_and_one_more_change(plan_for):
    report = plan_for("claims-api", platform="win32")
    assert changes(report) == {**EXPECTED, "winpipe": ("1.2.0", "1.3.0", "minor")}
    assert report.pins["httpkit"] == Version("3.0.3")


def test_python_marker_adds_the_backport_on_old_interpreters(plan_for):
    old = plan_for("claims-api", python="3.8")
    assert old.pins["backportlib"] == Version("1.2.0")  # newest, no pin and nothing constrains it
    assert next(c for c in old.changes if c.package == "backportlib").kind == "added"
    assert "backportlib" not in plan_for("claims-api").pins


def test_requirements_and_pylock_forms_give_identical_plans(plan_for):
    a = plan_for("claims-api", kind="requirements.txt").to_json()
    b = plan_for("claims-api", kind="pylock.toml").to_json()
    assert a == b


def test_naive_one_at_a_time_lock_is_rejected_by_verify(index, advisories):
    env = Environment()
    lock = read_lock(fixtures.lock_path("claims-api"), env)
    direct = read_direct(fixtures.project_path("claims-api"))
    naive = naive_lock(lock, index, advisories, env)
    report = verify_lock(naive, direct, index, advisories, env)
    messages = [v.message for v in report.violations]
    assert not report.ok
    assert any(m.startswith("cloudcore 1.8.0 requires urlpool<2.1") for m in messages)
    assert any(m.startswith("authlite 1.6.0 requires jwtcore") for m in messages)


def test_plan_passes_the_independent_verifier(plan_for, index, advisories):
    env = Environment()
    report = plan_for("claims-api")
    direct = read_direct(fixtures.project_path("claims-api"))
    result = verify_lock(report.pins, direct, index, advisories, env)
    assert result.ok and [h.advisory for h in result.advisories] == [
        "DEMO-2026-0006",
        "DEMO-2026-0007",
    ]
