from __future__ import annotations

import json

from hypothesis import given
from hypothesis import strategies as st
from packaging.version import Version

from bumpplan.osv import load_advisories, parse_advisory


def record(events, *, name="demo", withdrawn=False, versions=None, extra=None):
    affected = {"package": {"ecosystem": "PyPI", "name": name}}
    if events is not None:
        affected["ranges"] = [{"type": "ECOSYSTEM", "events": events}]
    if versions:
        affected["versions"] = versions
    data = {"id": "T-1", "affected": [affected, *(extra or [])]}
    if withdrawn:
        data["withdrawn"] = "2026-01-01T00:00:00Z"
    return parse_advisory(data)


def test_introduced_zero_fixed_marks_earlier_versions():
    adv = record([{"introduced": "0"}, {"fixed": "2.2.2"}])
    assert adv.affects("demo", Version("2.2.1"))
    assert not adv.affects("demo", Version("2.2.2"))
    assert adv.affects("demo", Version("0.0.1"))


def test_last_affected_is_inclusive():
    adv = record([{"introduced": "1.0"}, {"last_affected": "1.4"}])
    assert adv.affects("demo", Version("1.4"))
    assert not adv.affects("demo", Version("1.4.1"))
    assert not adv.affects("demo", Version("0.9"))


def test_two_ranges_are_ored():
    adv = parse_advisory(
        {
            "id": "T-2",
            "affected": [
                {
                    "package": {"ecosystem": "PyPI", "name": "demo"},
                    "ranges": [
                        {"type": "ECOSYSTEM", "events": [{"introduced": "1.0"}, {"fixed": "1.3"}]},
                        {"type": "ECOSYSTEM", "events": [{"introduced": "2.0"}, {"fixed": "2.2"}]},
                    ],
                }
            ],
        }
    )
    hits = [
        v
        for v in ("0.9", "1.0", "1.2", "1.3", "1.9", "2.0", "2.1.5", "2.2")
        if adv.affects("demo", Version(v))
    ]
    assert hits == ["1.0", "1.2", "2.0", "2.1.5"]


def test_prerelease_orders_before_final():
    adv = record([{"introduced": "0"}, {"fixed": "2.0.0"}])
    assert adv.affects("demo", Version("2.0.0rc1"))
    assert not adv.affects("demo", Version("2.0.0"))


def test_withdrawn_advisory_affects_nothing():
    adv = record([{"introduced": "0"}], withdrawn=True)
    assert not adv.affects("demo", Version("1.0"))


def test_explicit_versions_list_and_name_normalisation():
    adv = record(None, name="Demo_Pkg", versions=["1.0.0", "1.0.1"])
    assert adv.affects("demo-pkg", Version("1.0.1"))
    assert not adv.affects("demo-pkg", Version("1.0.2"))


def test_non_pypi_and_non_ecosystem_entries_are_ignored():
    adv = parse_advisory(
        {
            "id": "T-3",
            "affected": [
                {"package": {"ecosystem": "npm", "name": "demo"}, "versions": ["1.0.0"]},
                {
                    "package": {"ecosystem": "PyPI", "name": "demo"},
                    "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}],
                },
            ],
        }
    )
    assert not adv.affects("demo", Version("1.0.0"))


def test_describe_renders_ranges():
    assert record([{"introduced": "0"}, {"fixed": "6.0.1"}]).describe("demo") == "<6.0.1"
    assert (
        record([{"introduced": "1.0"}, {"last_affected": "1.4"}]).describe("demo") == ">=1.0,<=1.4"
    )
    assert record([{"introduced": "1.0"}]).describe("demo") == ">=1.0"


def test_published_fix_rules():
    versions = {"demo": (Version("1.0"), Version("1.1"), Version("1.2"))}
    assert record([{"introduced": "0"}, {"fixed": "1.1"}]).has_published_fix(versions)
    assert not record([{"introduced": "0"}, {"fixed": "9.9"}]).has_published_fix(versions)
    assert not record([{"introduced": "1.0"}]).has_published_fix(versions)
    assert record([{"introduced": "1.0"}, {"last_affected": "1.1"}]).has_published_fix(versions)
    assert not record([{"introduced": "1.0"}, {"last_affected": "1.2"}]).has_published_fix(versions)


def test_load_advisories_reads_sorted_directory(tmp_path):
    for name in ("b", "a"):
        (tmp_path / f"{name}.json").write_text(json.dumps({"id": f"ID-{name}", "affected": []}))
    assert [a.id for a in load_advisories(tmp_path)] == ["ID-a", "ID-b"]


version_text = st.tuples(st.integers(0, 4), st.integers(0, 4), st.integers(0, 4)).map(
    lambda t: ".".join(map(str, t))
)


@given(version_text, version_text)
def test_fixed_range_matches_plain_comparison(fixed, probe):
    adv = record([{"introduced": "0"}, {"fixed": fixed}])
    assert adv.affects("demo", Version(probe)) == (Version(probe) < Version(fixed))


@given(version_text, version_text, version_text)
def test_last_affected_range_matches_interval(low, high, probe):
    if Version(low) > Version(high):
        low, high = high, low
    adv = record([{"introduced": low}, {"last_affected": high}])
    assert adv.affects("demo", Version(probe)) == (Version(low) <= Version(probe) <= Version(high))


def test_published_fix_ignores_yanked_and_lower_versions():
    versions = {"demo": (Version("1.0"), Version("1.5"), Version("2.0"))}
    adv = record([{"introduced": "1.0"}, {"fixed": "2.0"}])
    assert adv.has_published_fix(versions)
    assert not adv.has_published_fix(versions, {"demo": (Version("1.5"),)})
    below = record([{"introduced": "1.0"}, {"last_affected": "1.0"}])
    assert below.has_published_fix(versions)
    assert not below.has_published_fix(versions, {"demo": (Version("1.0"),)})
