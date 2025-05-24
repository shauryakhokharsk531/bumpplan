from __future__ import annotations

import pytest
from packaging.version import Version

from bumpplan import fixtures
from bumpplan.env import Environment
from bumpplan.inputs import (
    read_direct,
    read_lock,
    read_pylock,
    read_requirements_txt,
    write_requirements,
)

LINUX = Environment("3.12", "linux")
WIN = Environment("3.12", "win32")


def test_requirements_ignore_hashes_comments_and_options():
    text = (
        "# header\n--index-url https://example.invalid/simple\n"
        "Alpha_Pkg==1.2.0 \\\n    --hash=sha256:abc \\\n    --hash=sha256:def\n"
        "beta==2.0  # trailing comment\n\n"
    )
    assert read_requirements_txt(text, LINUX) == {
        "alpha-pkg": Version("1.2.0"),
        "beta": Version("2.0"),
    }


def test_requirements_marker_lines_follow_the_environment():
    text = 'a==1.0\nb==2.0 ; sys_platform == "win32"\n'
    assert set(read_requirements_txt(text, LINUX)) == {"a"}
    assert set(read_requirements_txt(text, WIN)) == {"a", "b"}


def test_requirements_reject_ranges():
    with pytest.raises(ValueError, match="exact pin"):
        read_requirements_txt("a>=1.0\n", LINUX)


def test_pylock_reads_packages_and_markers():
    text = (
        'lock-version = "1.0"\n[[packages]]\nname = "a"\nversion = "1.0"\n'
        '[[packages]]\nname = "b"\nversion = "2.0"\nmarker = \'sys_platform == "win32"\'\n'
        '[[packages]]\nname = "vcs-only"\n'
    )
    assert read_pylock(text, LINUX) == {"a": Version("1.0")}
    assert set(read_pylock(text, WIN)) == {"a", "b"}


def test_fixture_lock_forms_agree():
    for service in fixtures.SERVICES:
        for env in (LINUX, WIN):
            a = read_lock(fixtures.lock_path(service, "requirements.txt"), env)
            b = read_lock(fixtures.lock_path(service, "pylock.toml"), env)
            assert a == b


def test_direct_requirements_come_from_project_dependencies():
    names = [r.name for r in read_direct(fixtures.project_path("claims-api"))]
    assert "yamlish" in names and "winpipe" in names


def test_write_requirements_is_sorted_and_stable():
    out = write_requirements({"b": Version("2.0"), "a": Version("1.0.1")})
    assert out == "a==1.0.1\nb==2.0\n"


def test_environment_rejects_unknown_platform():
    with pytest.raises(ValueError, match="unknown platform"):
        Environment("3.12", "plan9")


def test_environment_markers_are_explicit():
    marks = Environment("3.8", "win32").markers()
    assert marks["python_version"] == "3.8" and marks["python_full_version"] == "3.8.0"
    assert marks["sys_platform"] == "win32" and marks["os_name"] == "nt"


@pytest.mark.parametrize("line", ["-r base.txt", "--requirement=base.txt", "-c c.txt", "-e ."])
def test_requirements_refuse_options_that_include_other_packages(line):
    with pytest.raises(ValueError, match="pulls in other packages"):
        read_requirements_txt(f"a==1.0\n{line}\n", LINUX)
