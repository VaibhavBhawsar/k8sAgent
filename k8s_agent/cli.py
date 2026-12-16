"""k8s-agent: find out why Kubernetes workloads are failing, then fix them with your approval.

  k8s-agent scan                          # every unhealthy pod in the current namespace
  k8s-agent scan -A                       # ... in all namespaces
  k8s-agent "why is payment crashing?"    # same as: k8s-agent ask "..."
  k8s-agent ask "why is x down?" -n shop
  k8s-agent audit show | verify
  k8s-agent ask "..." --scenario oom-payment   # offline demo, no cluster needed
"""
import argparse
import json
import re
import sys

from . import audit, collector, fixer, llm
from .diagnose import Diagnosis, diagnose
from .redact import redact_snapshot
from .scenarios import HEALTHY, SCENARIOS

COMMANDS = {"ask", "scan", "audit", "eval"}
STOPWORDS = {"why", "is", "my", "the", "app", "pod", "pods", "crashing", "failing", "down", "broken", "not", "what",
             "wrong", "with", "how", "does", "keep", "keeps", "restarting", "stuck", "and", "for", "can", "cant"}


def pod_app_names(p: dict) -> set[str]:
    """Names a user might call this pod: label values and the workload name from the pod name."""
    names = {p["labels"].get("app"), p["labels"].get("app.kubernetes.io/name")}
    parts = p["name"].split("-")
    for cut in (2, 1):  # deployment pods end in -<rs-hash>-<pod-hash>
        if len(parts) > cut:
            names.add("-".join(parts[:-cut]))
    return {n for n in names if n}


def infer_targets(question: str, pods: list[dict]) -> set[tuple[str, str]]:
    """Match words in the question to pods. Returns {(namespace, app)}; empty means 'look at everything'."""
    q = question.lower()
    words = {w for w in re.findall(r"[a-z0-9][a-z0-9_-]*", q) if w not in STOPWORDS and len(w) >= 3}
    hits = set()
    for p in pods:
        for name in pod_app_names(p):
            n = name.lower()
            if n in q.split() or n in words or any(w.rstrip("s") == n or n.rstrip("s") == w for w in words) or (len(n) >= 4 and n in q):
                app = p["labels"].get("app") or p["labels"].get("app.kubernetes.io/name")
                if app:
                    hits.add((p["namespace"], app))
    return hits


def print_finding(d: Diagnosis, ai: llm.AIAnalysis | None) -> None:
    print(f"\n[{d.cause}] {d.pod}\n{d.summary}")
    for e in d.evidence:
        print(f"  evidence: {e}")
    if d.advice:
        print(f"  advice: {d.advice}")
    if ai:
        print(f"  AI analysis ({ai.confidence} confidence, advice only, not executed): {ai.summary}")
        for q in ai.evidence:
            print(f"    quoted from cluster data: {q}")
        if ai.advice:
            print(f"    suggestion: {ai.advice}")
        if ai.dropped_evidence:
            print(f"    ({ai.dropped_evidence} quote(s) removed because they were not found in the data)")


def run(snapshot: dict, question: str, args) -> int:
    safe = redact_snapshot(snapshot)
    findings = diagnose(safe)
    problems = [d for d in findings if d.cause != "healthy"]
    audit.try_record("diagnosis", question=question, context=collector.current_context() if not args.scenario else "scenario",
                 pods=len(snapshot.get("pods", [])), causes=[f"{d.pod}:{d.cause}" for d in findings])

    ais = {}
    if not args.no_ai:
        for d in problems:
            ais[d.pod] = llm.analyze(d, snapshot, question)

    if args.json:
        print(json.dumps([{**d.__dict__, "fix": d.fix.__dict__ if d.fix else None,
                           "ai": ais[d.pod].__dict__ if ais.get(d.pod) else None} for d in findings], indent=2, default=str))
        return 1 if problems else 0

    if not problems:
        print(f"No problems found in {len(snapshot.get('pods', []))} pod(s).")
        return 0
    print(f"{len(problems)} problem(s) found in {len(snapshot.get('pods', []))} pod(s).")
    for d in problems:
        print_finding(d, ais.get(d.pod))
    for d in problems:
        if d.fix:
            print("->", fixer.apply_with_approval(d.fix, dry_run=args.dry_run or bool(args.scenario)))
    return 1


def load_snapshot(args, question: str) -> dict:
    if args.scenario:
        found = {s[0]: s[3] for s in SCENARIOS + [HEALTHY]}
        if args.scenario not in found:
            raise SystemExit(f"unknown scenario. choose from: {', '.join(found)}")
        return found[args.scenario]
    ns = None if args.all_namespaces else (args.namespace or collector.current_namespace())
    reader = args.reader_sa
    try:
        if args.cmd == "ask" and not args.app:
            targets = infer_targets(question, collector.list_apps(ns, reader))
            if targets:
                print("looking at: " + ", ".join(f"{a} ({n})" for n, a in sorted(targets)))
                snaps = [collector.collect_live(n, a, reader_sa=reader) for n, a in sorted(targets)]
                return {"namespace": ns or "*", "pods": [p for s in snaps for p in s["pods"]],
                        "events": [e for s in snaps for e in s["events"]],
                        "logs": {k: v for s in snaps for k, v in s["logs"].items()}}
        return collector.collect_live(ns, args.app, reader_sa=reader)
    except (RuntimeError, FileNotFoundError) as e:
        raise SystemExit(f"could not read the cluster: {e}")


def cmd_audit(args) -> int:
    if args.action == "verify":
        ok, n, msg = audit.verify()
        print(f"{'OK' if ok else 'TAMPERED'}: {n} entries checked, {msg}  ({audit.log_path()})")
        return 0 if ok else 2
    for rec in audit.tail(args.n):
        extra = {k: v for k, v in rec.items() if k not in ("ts", "user", "event", "prev", "hash")}
        print(f"{rec['ts']}  {rec['user']:<10} {rec['event']:<14} {json.dumps(extra)[:200]}")
    return 0


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] not in COMMANDS and not argv[0].startswith("-"):
        argv.insert(0, "ask")  # `k8s-agent "why is x failing?"`

    ap = argparse.ArgumentParser(prog="k8s-agent", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(p):
        p.add_argument("-n", "--namespace", help="default: the namespace of your current kubectl context")
        p.add_argument("-A", "--all-namespaces", action="store_true")
        p.add_argument("--reader-sa", help="run reads as <namespace>:<serviceaccount> (least privilege)")
        p.add_argument("--no-ai", action="store_true", help="skip the AI fallback")
        p.add_argument("--json", action="store_true", help="machine-readable output")
        p.add_argument("--dry-run", action="store_true", help="ask for approval but do not execute fixes")
        p.add_argument("--scenario", help="use a built-in recorded scenario instead of a cluster")

    ask = sub.add_parser("ask", help="ask why something is failing")
    ask.add_argument("question")
    ask.add_argument("--app", help="pod label app=<name>; normally inferred from the question")
    common(ask)
    scan = sub.add_parser("scan", help="find every unhealthy pod")
    common(scan)
    scan.set_defaults(app=None)
    au = sub.add_parser("audit", help="show or verify the audit log")
    au.add_argument("action", choices=["show", "verify"])
    au.add_argument("-n", type=int, default=20)
    ev = sub.add_parser("eval", help="score the diagnoser on the built-in scenarios")
    ev.add_argument("--fixtures")

    args = ap.parse_args(argv)
    if args.cmd == "audit":
        return cmd_audit(args)
    if args.cmd == "eval":
        from .eval import run as run_eval
        return run_eval(args.fixtures)
    question = getattr(args, "question", "scan for unhealthy pods")
    audit.try_record("question", question=question, command=args.cmd)
    return run(load_snapshot(args, question), question, args)


if __name__ == "__main__":
    raise SystemExit(main())
