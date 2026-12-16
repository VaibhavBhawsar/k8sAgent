"""Score the agent against REAL broken workloads on a live cluster (e.g. kind).

    python -m k8s_agent.live_eval --save-fixtures tests/fixtures/real --summary summary.md

Needs kubectl pointing at a throwaway cluster. This harness creates and deletes namespaces
`shop` and `shop-quota`, so never point it at a cluster you care about (it asks for
--i-know-this-is-a-test-cluster unless the context name starts with kind-/minikube).
It is test tooling only; the agent itself never uses these mutating calls.
"""
import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

from . import collector
from .cluster_scenarios import LIVE_SCENARIOS, NAMESPACES
from .diagnose import diagnose
from .redact import redact_snapshot

TAINT = "dedicated=infra:NoSchedule"


def kubectl(*args, input_text=None, check=True):
    out = subprocess.run(["kubectl", *args], input=input_text, capture_output=True, text=True, timeout=120)
    if check and out.returncode != 0:
        raise RuntimeError(f"kubectl {' '.join(args)} failed: {out.stderr.strip()}")
    return out.stdout


def apply(objects):
    kubectl("apply", "-f", "-", input_text=json.dumps({"apiVersion": "v1", "kind": "List", "items": objects}))


def pod_ready(snap):
    pods = snap.get("pods", [])
    return bool(pods) and all(st.get("ready") for p in pods for st in p.get("status", {}).get("containerStatuses", []))


def observe(sc, reader_sa):
    snap = collector.collect_live(sc["namespace"], sc["app"], reader_sa=reader_sa)
    safe = redact_snapshot(snap)
    return snap, safe, diagnose(safe)[0]


def settle(scenarios, timeout, interval, reader_sa):
    """Poll until each scenario's diagnosis is the same for 3 polls in a row (or timeout)."""
    state = {sc["name"]: {"history": [], "snap": None, "diag": None, "settled_at": None} for sc in scenarios}
    start = time.time()
    while time.time() - start < timeout:
        for sc in scenarios:
            st = state[sc["name"]]
            if st["settled_at"]:
                continue
            raw, safe, diag = observe(sc, reader_sa)
            st.update(snap=safe, diag=diag, raw=raw)
            st["history"].append(diag.cause)
            last3 = st["history"][-3:]
            stable = len(last3) == 3 and len(set(last3)) == 1
            ok_state = (diag.cause != "healthy") or (sc.get("expect_ready") and pod_ready(raw))
            if stable and ok_state:
                st["settled_at"] = round(time.time() - start)
        if all(s["settled_at"] for s in state.values()):
            break
        time.sleep(interval)
    return state


def describe_failure(snap):
    lines = []
    for p in snap.get("pods", []):
        for st in p.get("status", {}).get("containerStatuses", []):
            lines.append(f"    container {st['name']}: state={json.dumps(st.get('state'))} last={json.dumps(st.get('lastState'))}")
        for c in p.get("status", {}).get("conditions", []):
            if c.get("status") == "False":
                lines.append(f"    condition {c.get('type')}: {c.get('message', '')}")
    for e in snap.get("events", [])[-6:]:
        lines.append(f"    event {e.get('reason')}: {e.get('message')}")
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--timeout", type=int, default=240, help="seconds to wait for diagnoses to settle")
    ap.add_argument("--interval", type=int, default=6)
    ap.add_argument("--save-fixtures", help="directory for redacted real snapshots")
    ap.add_argument("--summary", help="write a markdown results table to this file")
    ap.add_argument("--keep", action="store_true", help="do not delete the test namespaces afterwards")
    ap.add_argument("--reader-sa", help="run all agent reads as <namespace>:<serviceaccount>")
    ap.add_argument("--i-know-this-is-a-test-cluster", action="store_true")
    args = ap.parse_args(argv)

    ctx = collector.current_context()
    if not (ctx.startswith(("kind-", "minikube")) or args.i_know_this_is_a_test_cluster):
        raise SystemExit(f"refusing to run on context '{ctx}'. Use a kind/minikube cluster or pass --i-know-this-is-a-test-cluster")
    print(f"context: {ctx}")

    apply([{"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": n}} for n in NAMESPACES])
    main_set = [s for s in LIVE_SCENARIOS if not s.get("needs_taint")]
    taint_set = [s for s in LIVE_SCENARIOS if s.get("needs_taint")]
    try:
        for sc in main_set:
            apply(sc["objects"])
        print(f"applied {len(main_set)} scenarios, waiting up to {args.timeout}s ...")
        results = settle(main_set, args.timeout, args.interval, args.reader_sa)

        if taint_set:
            kubectl("taint", "nodes", "-l", "!node-role.kubernetes.io/control-plane", TAINT, "--overwrite")
            try:
                for sc in taint_set:
                    apply(sc["objects"])
                results.update(settle(taint_set, min(args.timeout, 90), args.interval, args.reader_sa))
            finally:
                kubectl("taint", "nodes", "-l", "!node-role.kubernetes.io/control-plane", TAINT + "-", check=False)
    finally:
        if not args.keep:
            for n in NAMESPACES:
                kubectl("delete", "namespace", n, "--wait=false", check=False)

    rows, correct = [], 0
    fixdir = Path(args.save_fixtures) if args.save_fixtures else None
    if fixdir:
        fixdir.mkdir(parents=True, exist_ok=True)
    for sc in main_set + taint_set:
        st = results[sc["name"]]
        got = st["diag"].cause if st["diag"] else "no-data"
        leaked = [s for s in sc["secrets"] if s in json.dumps(st["snap"])]
        raw_had = [s for s in sc["secrets"] if s in json.dumps(st.get("raw"))]
        ok = got == sc["expected"] and not leaked
        correct += ok
        rows.append((sc["name"], sc["expected"], got, ok, leaked, raw_had, st["settled_at"]))
        print(f"{'PASS' if ok else 'FAIL'}  {sc['name']:<18} expected={sc['expected']:<28} got={got:<28} settled={st['settled_at']}s"
              + (f" LEAKED={leaked}" if leaked else ""))
        if not ok and st["snap"]:
            print(describe_failure(st["snap"]))
        if fixdir and st["snap"]:
            (fixdir / f"{sc['name']}.json").write_text(json.dumps(
                {"name": sc["name"], "expected": sc["expected"], "snapshot": st["snap"]}, indent=2, sort_keys=True))

    total = len(rows)
    print(f"\n{correct}/{total} correct ({correct / total:.0%}) on a real cluster ({ctx}); "
          f"secrets seen in raw data: {sorted({s for r in rows for s in r[5]})}; leaked after redaction: {sorted({s for r in rows for s in r[4]})}")
    if args.summary:
        lines = [f"## Live cluster eval: {correct}/{total} correct ({correct / total:.0%})", "",
                 "| scenario | expected | got | result | settled (s) |", "|---|---|---|---|---|"]
        lines += [f"| {n} | {e} | {g} | {'✅' if ok else '❌'}{' LEAK' if lk else ''} | {t} |" for n, e, g, ok, lk, _, t in rows]
        Path(args.summary).write_text("\n".join(lines) + "\n")
    return 0 if correct == total else 1


if __name__ == "__main__":
    sys.exit(main())
