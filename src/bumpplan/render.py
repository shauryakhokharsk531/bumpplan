"""Plain-text rendering of plans, verification results and advisory explanations."""

from __future__ import annotations

from bumpplan.core import describe_advisory
from bumpplan.osv import Advisory
from bumpplan.planner import PlanReport
from bumpplan.verify import VerifyReport


def table(headers: list[str], rows: list[list[str]]) -> str:
    widths = [
        max(len(h), *(len(r[i]) for r in rows)) if rows else len(h) for i, h in enumerate(headers)
    ]
    lines = ["  ".join(h.ljust(w) for h, w in zip(headers, widths, strict=True)).rstrip()]
    for row in rows:
        lines.append("  ".join(c.ljust(w) for c, w in zip(row, widths, strict=True)).rstrip())
    return "\n".join(lines)


def render_plan(report: PlanReport) -> str:
    o = report.objective
    out = [
        f"Plan for {report.env.label()}",
        f"Objective: {o.advisories} advisories open, {o.major_bumps} major bumps, "
        f"{o.packages_changed} packages changed, version distance {o.version_distance}",
        "",
        f"Changes ({len(report.changes)})",
    ]
    rows = [
        [
            c.package,
            str(c.old) if c.old else "-",
            str(c.new) if c.new else "-",
            c.kind,
            ", ".join(c.cleared) or "-",
        ]
        for c in report.changes
    ]
    out.append(table(["package", "from", "to", "bump", "clears"], rows))
    out += [
        "",
        f"Cleared advisories ({len(report.cleared)}): " + (", ".join(report.cleared) or "none"),
    ]
    out += ["", f"Open advisories ({len({i.advisory for i in report.open})})"]
    if not report.open:
        out.append("none")
        return "\n".join(out)
    rows = [[i.advisory, i.package, str(i.version), i.reason] for i in report.open]
    lines = table(["advisory", "package", "version", "reason"], rows).splitlines()
    out.append(lines[0])
    for item, line in zip(report.open, lines[1:], strict=True):
        out.append(line)
        if item.core:
            out.append(f"  core ({len(item.core)}): " + " + ".join(item.core))
        if item.reopens:
            out.append("  clearing it would open: " + ", ".join(item.reopens))
    return "\n".join(out)


def render_verify(report: VerifyReport, checked: int, label: str) -> str:
    out = [f"Verified {checked} locked packages ({label})"]
    if report.violations:
        out.append(f"Violations ({len(report.violations)})")
        out += [f"  {v.message}" for v in report.violations]
    else:
        out.append("No violations: every requirement is satisfied")
    out.append(f"Advisories affecting the lock ({len(report.advisories)})")
    out += [f"  {h.advisory}  {h.package} {h.version}" for h in report.advisories]
    if report.yanked:
        out.append(f"Yanked versions locked ({len(report.yanked)})")
        out += [f"  {name} {version}" for name, version in report.yanked]
    return "\n".join(out)


def render_explain(
    advisory: Advisory,
    lock: dict,
    planned: dict,
    report: PlanReport,
) -> str:
    out = [f"{advisory.id}: {advisory.summary}" if advisory.summary else advisory.id]
    if advisory.withdrawn:
        out.append("Withdrawn: ignored, it affects nothing.")
        return "\n".join(out)
    out.append(describe_advisory(advisory))
    for name in sorted(advisory.packages):
        for label, versions in (("locked", lock), ("planned", planned)):
            version = versions.get(name)
            if version is None:
                out.append(f"  {label} {name}: not present")
            else:
                verdict = "affected" if advisory.affects(name, version) else "not affected"
                out.append(f"  {label} {name} {version}: {verdict}")
    items = [i for i in report.open if i.advisory == advisory.id]
    if not items:
        was = any(advisory.affects(n, v) for n, v in lock.items())
        out.append("Status: cleared by the plan" if was else "Status: does not affect the lock")
        return "\n".join(out)
    first = items[0]
    out.append(f"Status: open ({first.reason})")
    if first.core:
        out.append(f"Core ({len(first.core)} constraints, irreducible):")
        out += [f"  {line}" for line in first.core]
    if first.reopens:
        out.append("Clearing it alone is possible but would open: " + ", ".join(first.reopens))
    return "\n".join(out)
