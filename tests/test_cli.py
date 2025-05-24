from __future__ import annotations

import json
import random

from typer.testing import CliRunner

from bumpplan import fixtures
from bumpplan.cli import app

from .conftest import clean

runner = CliRunner()


def args(service="claims-api", kind="requirements.txt", extra=()):
    return [
        "--lock", str(fixtures.lock_path(service, kind)),
        "--project", str(fixtures.project_path(service)),
        "--index", str(fixtures.index_path()),
        "--advisories", str(fixtures.advisories_dir()),
        *extra,
    ]  # fmt: skip


def run(*cli):
    result = runner.invoke(app, list(cli))
    return result, clean(result.output)


def test_plan_prints_change_table_cleared_and_open_tables():
    result, text = run("plan", *args())
    assert result.exit_code == 0
    assert "Changes (8)" in text and "httpkit 3.0.1 3.0.3 patch DEMO-2026-0002" in text
    assert (
        "Cleared advisories (4): DEMO-2026-0001, DEMO-2026-0002, DEMO-2026-0003, DEMO-2026-0005"
        in text
    )
    assert "DEMO-2026-0006 logfmt 1.2.0 no-fix-published" in text
    assert "core (2): direct: yamlish<6 + DEMO-2026-0007: affected <6.0.1" in text
    assert "DEMO-2026-0008" not in text


def test_plan_json_has_the_documented_shape():
    result, _ = run("plan", *args(extra=["--json"]))
    data = json.loads(result.output)
    assert data["objective"] == {
        "advisories": 2, "major_bumps": 0, "packages_changed": 8, "version_distance": 16,
    }  # fmt: skip
    assert data["environment"] == {"python": "3.12", "platform": "linux"}
    assert {c["package"] for c in data["changes"]} >= {"urlpool", "cloudcore"}
    assert data["pins"]["urlpool"] == "2.2.1" and "winpipe" not in data["pins"]


def test_plan_json_is_byte_identical_across_runs():
    first = runner.invoke(app, ["plan", *args(extra=["--json"])]).output
    second = runner.invoke(app, ["plan", *args(extra=["--json"])]).output
    assert first == second


def test_plan_json_ignores_the_package_order_of_the_index(tmp_path):
    data = json.loads(fixtures.index_path().read_text())
    names = list(data)
    random.Random(3).shuffle(names)
    shuffled = {n: dict(reversed(list(data[n].items()))) for n in names}
    path = tmp_path / "shuffled.json"
    path.write_text(json.dumps(shuffled))
    base = runner.invoke(app, ["plan", *args(extra=["--json"])]).output
    other_args = args(extra=["--json"])
    other_args[other_args.index("--index") + 1] = str(path)
    assert runner.invoke(app, ["plan", *other_args]).output == base


def test_lock_forms_give_identical_cli_output():
    a = runner.invoke(app, ["plan", *args(extra=["--json"])]).output
    b = runner.invoke(app, ["plan", *args(kind="pylock.toml", extra=["--json"])]).output
    assert a == b


def test_plan_platform_flag_changes_the_plan():
    _, text = run("plan", *args(extra=["--platform", "win32"]))
    assert "winpipe 1.2.0 1.3.0 minor" in text and "Changes (9)" in text


def test_write_then_verify_round_trip(tmp_path):
    out = tmp_path / "requirements.fixed.txt"
    assert runner.invoke(app, ["plan", *args(extra=["--write", str(out)])]).exit_code == 0
    lines = out.read_text().splitlines()
    assert "urlpool==2.2.1" in lines and "cloudcore==1.9.0" in lines and len(lines) == 19
    result, text = run(
        "verify", str(out), "--project", str(fixtures.project_path("claims-api")),
        "--index", str(fixtures.index_path()), "--advisories", str(fixtures.advisories_dir()),
    )  # fmt: skip
    assert result.exit_code == 0
    assert "No violations" in text and "Advisories affecting the lock (2)" in text


def test_verify_fails_on_a_broken_lock(tmp_path):
    lock = fixtures.lock_path("claims-api").read_text().replace("urlpool==2.0.1", "urlpool==2.2.1")
    bad = tmp_path / "bad.txt"
    bad.write_text(lock)
    result, text = run(
        "verify", str(bad), "--project", str(fixtures.project_path("claims-api")),
        "--index", str(fixtures.index_path()), "--advisories", str(fixtures.advisories_dir()),
    )  # fmt: skip
    assert result.exit_code == 1
    assert "cloudcore 1.8.0 requires urlpool<2.1, but urlpool 2.2.1 is locked" in text


def test_verify_can_fail_on_open_advisories():
    base = [
        "verify", str(fixtures.lock_path("claims-api")),
        "--project", str(fixtures.project_path("claims-api")),
        "--index", str(fixtures.index_path()), "--advisories", str(fixtures.advisories_dir()),
    ]  # fmt: skip
    assert runner.invoke(app, base).exit_code == 0
    assert runner.invoke(app, [*base, "--fail-on-advisories"]).exit_code == 1


def test_explain_shows_range_evaluation_and_core():
    result, text = run("explain", "DEMO-2026-0007", *args())
    assert result.exit_code == 0
    assert "DEMO-2026-0007: affected <6.0.1" in text
    assert "locked yamlish 5.4.1: affected" in text and "planned yamlish 5.4.1: affected" in text
    assert "Status: open (conflict)" in text
    assert (
        "Core (2 constraints, irreducible): direct: yamlish<6 DEMO-2026-0007: affected <6.0.1"
        in text
    )


def test_explain_covers_cleared_withdrawn_and_unknown_advisories():
    _, cleared = run("explain", "DEMO-2026-0002", *args())
    assert "planned httpkit 3.0.3: not affected" in cleared and "cleared by the plan" in cleared
    _, withdrawn = run("explain", "DEMO-2026-0008", *args())
    assert "Withdrawn" in withdrawn
    result, _ = run("explain", "NOPE-1", *args())
    assert result.exit_code == 2


def test_bad_inputs_exit_with_status_two(tmp_path):
    result, text = run("plan", *args(extra=["--platform", "plan9"]))
    assert result.exit_code == 2 and "unknown platform" in text
    broken = tmp_path / "lock.txt"
    broken.write_text("httpkit>=3\n")
    other = args()
    other[other.index("--lock") + 1] = str(broken)
    result, text = run("plan", *other)
    assert result.exit_code == 2 and "exact pin" in text


def test_demo_runs_plan_verify_and_the_naive_comparison():
    result, text = run("demo")
    assert result.exit_code == 0
    assert "Changes (8)" in text
    assert (
        "(what `plan --write` saves, then `verify` on that file) Verified 19 locked packages"
        in text
    )
    assert "No violations: every requirement is satisfied" in text
    assert "cloudcore 1.8.0 requires urlpool<2.1, but urlpool 2.2.1 is locked" in text


def test_demo_accepts_other_services():
    result, text = run("demo", "--service", "docs-render")
    assert result.exit_code == 0 and "svgrender 2.0.0 2.1.1 minor" in text


def test_demo_with_unknown_service_exits_2_without_traceback():
    result, text = run("demo", "--service", "nope")
    assert result.exit_code == 2
    assert "error: unknown service 'nope'" in text and "Traceback" not in text


def test_demo_labels_are_not_presented_as_commands():
    _, text = run("demo")
    assert "$ bumpplan verify" not in text
    assert "# verify the planned pins" in text and "# verify the naive upgrade" in text


def test_plan_allow_downgrade_flag_reaches_the_planner(tmp_path):
    index = tmp_path / "index.json"
    index.write_text(
        json.dumps(
            {"foo": {v: {"requires_dist": [], "yanked": False} for v in ("1.0", "2.0", "2.7")}}
        )
    )
    adv = tmp_path / "adv"
    adv.mkdir()
    (adv / "X-3.json").write_text(
        json.dumps(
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
    )
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "x"\nversion = "0"\ndependencies = ["foo"]\n'
    )
    (tmp_path / "requirements.txt").write_text("foo==2.7\n")
    base = ["plan", "--lock", str(tmp_path / "requirements.txt"),
            "--project", str(tmp_path / "pyproject.toml"),
            "--index", str(index), "--advisories", str(adv), "--json"]  # fmt: skip
    refused = json.loads(run(*base)[0].output)
    allowed = json.loads(run(*base, "--allow-downgrade")[0].output)
    assert refused["objective"]["advisories"] == 1 and not refused["changes"]
    assert allowed["objective"]["advisories"] == 0
    assert [(c["package"], c["to"]) for c in allowed["changes"]] == [("foo", "2.0")]
