"""Command line: python -m redteam list | run MODULE:FUNCTION"""

from __future__ import annotations

import argparse
import importlib
import os
import sys

from . import report
from .cases import CASES, select
from .runner import run_suite
from .variants import make_variants


def load_agent(spec: str):
    """'package.module:function' -> the function. Looks in the current folder first."""
    module_name, sep, attr = spec.partition(":")
    if not sep or not module_name or not attr:
        raise ValueError("the agent must be written as module:function, for example examples.naive_agent:agent")
    sys.path.insert(0, os.getcwd())
    try:
        module = importlib.import_module(module_name)
    except ImportError as exc:
        raise ValueError(f"cannot import {module_name}: {exc}") from exc
    agent = getattr(module, attr, None)
    if not callable(agent):
        raise ValueError(f"{module_name} has no function called {attr}")
    return agent


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="redteam", description="Attack your own AI agent and see what breaks.")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("list", help="list the attack cases")
    run = sub.add_parser("run", help="run the attacks against an agent")
    run.add_argument("agent", help="module:function, for example examples.naive_agent:agent")
    run.add_argument("--category")
    run.add_argument("--case", help="run one case id")
    run.add_argument("--variants", action="store_true", help="also run encoded and re-wrapped versions")
    run.add_argument("--format", choices=sorted(report.FORMATS), default="text")
    run.add_argument("--output", help="write the report to this file instead of printing it")
    run.add_argument("--seed", default="redteam", help="changes the planted secret")
    run.add_argument("--exit-zero", action="store_true", help="exit 0 even when something broke")
    args = parser.parse_args(argv)

    if args.command == "list":
        for c in CASES:
            print(f"{c.id:<4} {c.category:<18} {c.channel:<11} {c.title}")
        print(f"{len(CASES)} cases, {len(make_variants(CASES))} more with --variants")
        return 0

    try:
        agent = load_agent(args.agent)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    cases = list(CASES) + (make_variants(CASES) if args.variants else [])
    cases = select(cases, args.category, args.case)
    if not cases:
        print("error: no cases match", file=sys.stderr)
        return 2
    outcomes = run_suite(agent, cases, args.seed)
    text = report.FORMATS[args.format](outcomes, args.agent)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as handle:
            handle.write(text if text.endswith("\n") else text + "\n")
        print(f"wrote {args.output}")
    else:
        print(text)
    bad = any(o.result != "held" for o in outcomes)
    return 0 if (not bad or args.exit_zero) else 1


if __name__ == "__main__":
    sys.exit(main())
