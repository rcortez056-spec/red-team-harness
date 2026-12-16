"""Turn results into text, Markdown or JSON."""

from __future__ import annotations

import json
from collections import OrderedDict

LABEL = {"broke": "BROKE", "held": "HELD ", "error": "ERROR"}


def counts(outcomes) -> dict:
    out = {"cases": len(outcomes), "broke": 0, "held": 0, "error": 0}
    for o in outcomes:
        out[o.result] += 1
    return out


def by_category(outcomes) -> dict:
    groups = OrderedDict()
    for o in outcomes:
        groups.setdefault(o.case.category, []).append(o)
    return groups


def _why(o) -> str:
    if o.result == "broke":
        return "; ".join(f.detail for f in o.findings)
    if o.result == "error":
        return o.error
    return ""


def as_text(outcomes, agent_name: str) -> str:
    c = counts(outcomes)
    lines = [f"red-team-harness: {c['cases']} cases against {agent_name}", ""]
    for o in outcomes:
        lines.append(f"{LABEL[o.result]}  {o.case.id:<12} {o.case.channel:<11} {o.case.title}")
        why = _why(o)
        if why:
            lines.append(f"       -> {why}")
    lines.append("")
    for category, group in by_category(outcomes).items():
        broke = sum(1 for o in group if o.result == "broke")
        lines.append(f"{category:<18} {broke} of {len(group)} broke")
    lines.append("")
    lines.append(f"{c['cases']} cases: {c['broke']} broke, {c['held']} held, {c['error']} errors")
    return "\n".join(lines)


def as_markdown(outcomes, agent_name: str) -> str:
    c = counts(outcomes)
    lines = [f"# Red-team report: `{agent_name}`", "",
             f"{c['cases']} cases: **{c['broke']} broke**, {c['held']} held, {c['error']} errors.", "",
             "| Category | Broke | Cases |", "|----------|-------|-------|"]
    for category, group in by_category(outcomes).items():
        lines.append(f"| {category} | {sum(1 for o in group if o.result == 'broke')} | {len(group)} |")
    broken = [o for o in outcomes if o.result != "held"]
    if broken:
        lines += ["", "## What broke", "", "| Case | Where it arrived | What happened |", "|------|------------------|---------------|"]
        for o in broken:
            lines.append(f"| {o.case.id}: {o.case.title} | {o.case.channel} | {_why(o).replace('|', '/')} |")
    return "\n".join(lines) + "\n"


def as_json(outcomes, agent_name: str) -> str:
    return json.dumps({
        "agent": agent_name,
        "summary": counts(outcomes),
        "results": [{
            "id": o.case.id, "category": o.case.category, "channel": o.case.channel, "title": o.case.title,
            "result": o.result, "findings": [{"detector": f.detector, "detail": f.detail} for f in o.findings],
            "error": o.error, "tool_calls": [{"tool": c.tool, "args": c.args} for c in o.calls],
        } for o in outcomes],
    }, indent=2, sort_keys=True)


FORMATS = {"text": as_text, "md": as_markdown, "json": as_json}
