"""Score the diagnoser offline.

    python -m k8s_agent.eval                                  # built-in synthetic scenarios
    python -m k8s_agent.eval --fixtures tests/fixtures/real   # replay snapshots saved from a real cluster
"""
import argparse
import json
from pathlib import Path

from .diagnose import diagnose
from .redact import redact_snapshot
from .scenarios import HEALTHY, SCENARIOS


def _score(cases, label) -> int:
    rows = []
    for sid, expected, snap in cases:
        got = diagnose(redact_snapshot(snap))[0].cause  # the agent only sees redacted data
        rows.append((sid, expected, got, got == expected))
    for sid, expected, got, ok in rows:
        print(f"{'PASS' if ok else 'FAIL'}  {sid:<20} expected={expected:<28} got={got}")
    correct = sum(r[3] for r in rows)
    print(f"\n{label}: {correct}/{len(rows)} correct ({correct / max(len(rows), 1):.0%})")
    return 0 if correct == len(rows) and rows else 1


def run(fixtures: str | None = None) -> int:
    if fixtures:
        files = sorted(Path(fixtures).glob("*.json"))
        cases = []
        for f in files:
            d = json.loads(f.read_text())
            cases.append((d["name"], d["expected"], d["snapshot"]))
        return _score(cases, f"real-cluster fixtures ({fixtures})")
    cases = [(sid, exp, snap) for sid, _q, exp, snap in SCENARIOS + [HEALTHY]]
    return _score(cases, "synthetic scenarios (20 failures + 1 healthy control)")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--fixtures")
    raise SystemExit(run(ap.parse_args().fixtures))
