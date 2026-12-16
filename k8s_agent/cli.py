"""Usage:
  python -m k8s_agent.cli ask "Why is payment crashing?" -n shop --app payment      (live cluster)
  python -m k8s_agent.cli ask "Why is payment crashing?" --scenario oom-payment     (offline demo)
"""
import argparse

from . import collector, fixer, llm
from .diagnose import diagnose
from .redact import redact_snapshot
from .scenarios import HEALTHY, SCENARIOS


def main() -> None:
    ap = argparse.ArgumentParser(prog="k8s-agent")
    sub = ap.add_subparsers(dest="cmd", required=True)
    ask = sub.add_parser("ask")
    ask.add_argument("question")
    ask.add_argument("-n", "--namespace", default="default")
    ask.add_argument("--app", help="value of the pod label app=")
    ask.add_argument("--scenario", help="use a recorded scenario instead of a live cluster")
    ask.add_argument("--dry-run", action="store_true", help="ask for approval but do not execute the fix")
    args = ap.parse_args()

    if args.scenario:
        found = {s[0]: s[3] for s in SCENARIOS + [HEALTHY]}
        if args.scenario not in found:
            raise SystemExit(f"unknown scenario. choose from: {', '.join(found)}")
        snapshot = found[args.scenario]
    else:
        snapshot = collector.collect_live(args.namespace, args.app)

    safe = redact_snapshot(snapshot)
    findings = diagnose(safe)
    for d in findings:
        print(f"\n[{d.cause}] {d.pod}\n{d.summary}")
        for e in d.evidence:
            print(f"  evidence: {e}")
        if d.advice:
            print(f"  advice: {d.advice}")
    text = llm.explain(args.question, snapshot, findings)
    if text:
        print(f"\nAI explanation:\n{text}")
    for d in findings:
        if d.fix:
            print("->", fixer.apply_with_approval(d.fix, dry_run=args.dry_run or bool(args.scenario)))


if __name__ == "__main__":
    main()
