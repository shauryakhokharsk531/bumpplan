"""Command line: plan, explain, verify and demo."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer

from bumpplan import fixtures
from bumpplan.env import Environment
from bumpplan.index import Index
from bumpplan.inputs import read_direct, read_lock, write_requirements
from bumpplan.naive import naive_lock
from bumpplan.osv import load_advisories
from bumpplan.planner import PlanReport, make_plan
from bumpplan.render import render_explain, render_plan, render_verify
from bumpplan.solver import PlanError
from bumpplan.verify import verify_lock

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="Smallest set of version bumps that clears every fixable advisory in a lockfile.",
)

LockOpt = Annotated[Path, typer.Option("--lock", help="requirements.txt or pylock.toml")]
ProjectOpt = Annotated[Path, typer.Option("--project", help="pyproject.toml with dependencies")]
IndexOpt = Annotated[Path, typer.Option("--index", help="JSON package index")]
AdvOpt = Annotated[Path, typer.Option("--advisories", help="directory of OSV JSON files")]
PythonOpt = Annotated[str, typer.Option("--python", help="target Python version")]
PlatformOpt = Annotated[str, typer.Option("--platform", help="linux, win32 or darwin")]


def _environment(python: str, platform: str) -> Environment:
    try:
        return Environment(python, platform)
    except ValueError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(2) from exc


def _plan(
    lock: Path,
    project: Path,
    index: Path,
    advisories: Path,
    env: Environment,
    allow_downgrade: bool = False,
):
    try:
        idx = Index.load(index)
        pins = read_lock(lock, env)
        direct = read_direct(project)
        found = load_advisories(advisories)
        return (
            pins,
            found,
            make_plan(idx, direct, pins, found, env, allow_downgrade=allow_downgrade),
        )
    except (PlanError, ValueError, OSError) as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(2) from exc


@app.command()
def plan(
    lock: LockOpt,
    project: ProjectOpt,
    index: IndexOpt,
    advisories: AdvOpt,
    python: PythonOpt = "3.12",
    platform: PlatformOpt = "linux",
    write: Annotated[Path | None, typer.Option("--write", help="write the new pins here")] = None,
    json_output: Annotated[bool, typer.Option("--json", help="machine-readable output")] = False,
    allow_downgrade: Annotated[bool, typer.Option("--allow-downgrade")] = False,
) -> None:
    """Plan the smallest consistent set of upgrades."""
    env = _environment(python, platform)
    _, _, report = _plan(lock, project, index, advisories, env, allow_downgrade)
    if write is not None:
        write.write_text(write_requirements(report.pins))
    typer.echo(report.to_json().rstrip("\n") if json_output else render_plan(report))


@app.command()
def explain(
    advisory_id: Annotated[str, typer.Argument(help="advisory id, for example DEMO-2026-0007")],
    lock: LockOpt,
    project: ProjectOpt,
    index: IndexOpt,
    advisories: AdvOpt,
    python: PythonOpt = "3.12",
    platform: PlatformOpt = "linux",
) -> None:
    """Show how one advisory evaluates against the lock and the plan."""
    env = _environment(python, platform)
    pins, found, report = _plan(lock, project, index, advisories, env)
    match = next((a for a in found if a.id == advisory_id), None)
    if match is None:
        typer.echo(f"error: no advisory {advisory_id} in the advisory directory", err=True)
        raise typer.Exit(2)
    typer.echo(render_explain(match, pins, report.pins, report))


@app.command()
def verify(
    lock_file: Annotated[Path, typer.Argument(help="lockfile to check")],
    project: ProjectOpt,
    index: IndexOpt,
    advisories: AdvOpt,
    python: PythonOpt = "3.12",
    platform: PlatformOpt = "linux",
    fail_on_advisories: Annotated[bool, typer.Option("--fail-on-advisories")] = False,
) -> None:
    """Check a lockfile independently of the planner."""
    env = _environment(python, platform)
    try:
        pins = read_lock(lock_file, env)
        report = verify_lock(
            pins, read_direct(project), Index.load(index), load_advisories(advisories), env
        )
    except (ValueError, OSError) as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(2) from exc
    typer.echo(render_verify(report, len(pins), env.label()))
    if not report.ok or (fail_on_advisories and report.advisories):
        raise typer.Exit(1)


@app.command()
def demo(
    service: Annotated[str, typer.Option(help="bundled service fixture")] = "claims-api",
) -> None:
    """Run plan and verify on a bundled fixture, and show the naive one-at-a-time upgrade."""
    env = Environment()
    try:
        index, found = Index.load(fixtures.index_path()), load_advisories(fixtures.advisories_dir())
        direct = read_direct(fixtures.project_path(service))
        pins = read_lock(fixtures.lock_path(service), env)
    except (ValueError, OSError) as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(2) from exc
    report: PlanReport = make_plan(index, direct, pins, found, env)
    typer.echo(f"$ bumpplan plan  ({service})")
    typer.echo(render_plan(report))
    typer.echo("")
    typer.echo("# verify the planned pins (what `plan --write` saves, then `verify` on that file)")
    checked = verify_lock(report.pins, direct, index, found, env)
    typer.echo(render_verify(checked, len(report.pins), env.label()))
    typer.echo("")
    typer.echo("# verify the naive upgrade: each affected package bumped alone")
    naive = naive_lock(pins, index, found, env)
    typer.echo(
        render_verify(verify_lock(naive, direct, index, found, env), len(naive), env.label())
    )


if __name__ == "__main__":  # pragma: no cover
    app()
